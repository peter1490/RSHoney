//! Attribute types and matching rules as data.
//!
//! The schema says, for each attribute type, which syntax its values have (and therefore how
//! equality, ordering and substring assertions compare), whether it is operational, single
//! valued, sensitive (reported in telemetry when returned) or a password. Matching rules
//! usable in extensible matches are declared by OID and names, each mapped to a built-in
//! comparison kind. Nothing here is product knowledge: it is all loaded from a descriptor.

use std::cmp::Ordering;
use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::dn;

/// Value syntax of an attribute, which selects its comparison functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Syntax {
    /// Unicode case-folded, surrounding spaces removed, inner runs of spaces collapsed.
    CaseIgnore,
    /// As `case_ignore` without case folding.
    CaseExact,
    /// Distinguished name, compared in normalised form.
    Dn,
    /// Signed decimal integer.
    Integer,
    /// Byte-for-byte.
    Octet,
    /// `TRUE` / `FALSE`, case-insensitive.
    Boolean,
    /// Generalized time, compared as upper-cased text.
    GeneralizedTime,
    /// Digits and spaces; spaces ignored.
    Numeric,
    /// Telephone number: spaces and hyphens ignored, case-insensitive.
    Telephone,
}

/// What a matching rule does in an extensible match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// Equality under a syntax.
    Equality(Syntax),
    /// Ordering (greater-or-equal) under a syntax.
    Ordering(Syntax),
    /// All bits of the assertion set in the value.
    BitAnd,
    /// Any bit of the assertion set in the value.
    BitOr,
    /// The value chain reaches the asserted DN, following the same attribute through the
    /// referenced entries (a bounded transitive closure).
    InChain,
}

/// How a password attribute's written values are decoded for credential capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordEncoding {
    /// The value is the password.
    Plain,
    /// UTF-16LE text surrounded by double quotes.
    Utf16leQuoted,
}

/// An attribute type definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttributeTypeDef {
    /// Primary name, in the case the directory displays it.
    pub name: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub oid: Option<String>,
    /// Defaults to the schema's `default_syntax`.
    #[serde(default)]
    pub syntax: Option<Syntax>,
    #[serde(default)]
    pub single_valued: bool,
    /// Returned only when requested by name or by the all-operational selector.
    #[serde(default)]
    pub operational: bool,
    /// Reported in search telemetry when returned.
    #[serde(default)]
    pub sensitive: bool,
    /// Written values are captured as credentials.
    #[serde(default)]
    pub password: Option<PasswordEncoding>,
}

/// A matching rule definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchingRuleDef {
    pub oid: String,
    #[serde(default)]
    pub names: Vec<String>,
    pub kind: RuleKind,
}

/// The schema section of a directory descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaDescriptor {
    /// Syntax of attributes the schema does not list.
    pub default_syntax: Syntax,
    #[serde(default)]
    pub attributes: Vec<AttributeTypeDef>,
    #[serde(default)]
    pub matching_rules: Vec<MatchingRuleDef>,
}

/// A schema problem.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("schema: {0}")]
pub struct SchemaError(pub String);

/// A compiled schema.
#[derive(Clone, Debug)]
pub struct Schema {
    default_syntax: Syntax,
    attrs: Vec<AttributeTypeDef>,
    /// Lower-cased name, alias or OID → index into `attrs`.
    by_name: HashMap<String, usize>,
    /// Lower-cased rule OID or name → kind.
    rules: HashMap<String, RuleKind>,
}

/// Lower-cased attribute description without options (`member;range=0-9` → `member`).
pub fn base_name(desc: &str) -> String {
    desc.split(';')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

impl Schema {
    /// Compiles a schema descriptor.
    pub fn from_descriptor(d: &SchemaDescriptor) -> Result<Schema, SchemaError> {
        let mut by_name = HashMap::new();
        for (i, a) in d.attributes.iter().enumerate() {
            if a.name.is_empty() || a.name.contains(';') {
                return Err(SchemaError(format!("bad attribute name {:?}", a.name)));
            }
            let mut names = vec![a.name.to_ascii_lowercase()];
            names.extend(a.aliases.iter().map(|n| n.to_ascii_lowercase()));
            if let Some(oid) = &a.oid {
                names.push(oid.to_ascii_lowercase());
            }
            for n in names {
                if by_name.insert(n.clone(), i).is_some() {
                    return Err(SchemaError(format!("attribute name {n} defined twice")));
                }
            }
        }
        let mut rules = HashMap::new();
        for r in &d.matching_rules {
            if !crate::persona::is_oid(&r.oid) {
                return Err(SchemaError(format!("bad matching rule OID {:?}", r.oid)));
            }
            rules.insert(r.oid.to_ascii_lowercase(), r.kind);
            for n in &r.names {
                rules.insert(n.to_ascii_lowercase(), r.kind);
            }
        }
        Ok(Schema {
            default_syntax: d.default_syntax,
            attrs: d.attributes.clone(),
            by_name,
            rules,
        })
    }

    /// Definition of attribute `desc` (options ignored, case-insensitive).
    pub fn attr(&self, desc: &str) -> Option<&AttributeTypeDef> {
        self.by_name
            .get(&base_name(desc))
            .and_then(|&i| self.attrs.get(i))
    }

    /// Canonical key of `desc`: the primary name lower-cased, or `desc` lower-cased without
    /// options when the schema does not list it.
    pub fn canonical(&self, desc: &str) -> String {
        match self.attr(desc) {
            Some(a) => a.name.to_ascii_lowercase(),
            None => base_name(desc),
        }
    }

    /// Whether the schema lists `desc`.
    pub fn is_known(&self, desc: &str) -> bool {
        self.attr(desc).is_some()
    }

    /// Syntax of `desc`.
    pub fn syntax(&self, desc: &str) -> Syntax {
        self.attr(desc)
            .and_then(|a| a.syntax)
            .unwrap_or(self.default_syntax)
    }

    /// Whether `desc` is operational.
    pub fn is_operational(&self, desc: &str) -> bool {
        self.attr(desc).is_some_and(|a| a.operational)
    }

    /// Whether `desc` is sensitive.
    pub fn is_sensitive(&self, desc: &str) -> bool {
        self.attr(desc).is_some_and(|a| a.sensitive)
    }

    /// Matching rule by OID or name.
    pub fn rule(&self, oid_or_name: &str) -> Option<RuleKind> {
        self.rules.get(&oid_or_name.to_ascii_lowercase()).copied()
    }

    /// Normalises a DN, mapping attribute types to canonical keys.
    pub fn normalize_dn(&self, s: &[u8]) -> Result<String, dn::DnError> {
        dn::normalize_with(s, &|t| self.canonical(t))
    }

    /// Normalised form of `v` under the syntax of `desc`, or `None` if `v` is not a valid
    /// value of that syntax. Used for equality, substrings, ordering and index keys.
    pub fn normalize(&self, desc: &str, v: &[u8]) -> Option<Vec<u8>> {
        self.normalize_syntax(self.syntax(desc), v)
    }

    /// Normalised form of `v` under `syntax`.
    pub fn normalize_syntax(&self, syntax: Syntax, v: &[u8]) -> Option<Vec<u8>> {
        normalize_value(syntax, v, &|t| self.canonical(t))
    }
}

fn collapse(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut space = false;
    for ch in s.trim().chars() {
        if ch.is_whitespace() {
            space = true;
        } else {
            if space && !out.is_empty() {
                out.push(' ');
            }
            space = false;
            out.push(ch);
        }
    }
    out
}

/// Normalised form of `v` under `syntax`.
pub fn normalize_value(
    syntax: Syntax,
    v: &[u8],
    canon: &dyn Fn(&str) -> String,
) -> Option<Vec<u8>> {
    match syntax {
        Syntax::CaseIgnore => Some(match std::str::from_utf8(v) {
            Ok(s) => collapse(s).to_lowercase().into_bytes(),
            Err(_) => v.to_ascii_lowercase(),
        }),
        Syntax::CaseExact => Some(match std::str::from_utf8(v) {
            Ok(s) => collapse(s).into_bytes(),
            Err(_) => v.to_vec(),
        }),
        Syntax::Dn => dn::normalize_with(v, canon).ok().map(String::into_bytes),
        Syntax::Integer => parse_int(v).map(|i| i.to_string().into_bytes()),
        Syntax::Octet => Some(v.to_vec()),
        Syntax::Boolean => {
            let s = std::str::from_utf8(v).ok()?.trim().to_ascii_uppercase();
            (s == "TRUE" || s == "FALSE").then(|| s.into_bytes())
        }
        Syntax::GeneralizedTime => {
            let s = std::str::from_utf8(v).ok()?.trim().to_ascii_uppercase();
            (!s.is_empty()).then(|| s.into_bytes())
        }
        Syntax::Numeric => {
            let s: String = std::str::from_utf8(v)
                .ok()?
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            s.chars()
                .all(|c| c.is_ascii_digit())
                .then(|| s.into_bytes())
        }
        Syntax::Telephone => {
            let s: String = std::str::from_utf8(v)
                .ok()?
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .collect::<String>()
                .to_lowercase();
            Some(s.into_bytes())
        }
    }
}

/// Parses a decimal integer (surrounding spaces allowed).
pub fn parse_int(v: &[u8]) -> Option<i128> {
    let s = std::str::from_utf8(v).ok()?.trim();
    if s.is_empty() || s.len() > 40 {
        return None;
    }
    s.parse::<i128>().ok()
}

/// Orders two normalised values of `syntax`; `None` when they are not comparable.
pub fn compare_normalized(syntax: Syntax, a: &[u8], b: &[u8]) -> Option<Ordering> {
    match syntax {
        Syntax::Integer => Some(parse_int(a)?.cmp(&parse_int(b)?)),
        Syntax::Boolean => None,
        _ => Some(a.cmp(b)),
    }
}

/// Whether `syntax` supports substring assertions.
pub fn supports_substrings(syntax: Syntax) -> bool {
    matches!(
        syntax,
        Syntax::CaseIgnore
            | Syntax::CaseExact
            | Syntax::Numeric
            | Syntax::Telephone
            | Syntax::Octet
            | Syntax::Dn
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalisation() {
        let c = |t: &str| t.to_owned();
        assert_eq!(
            normalize_value(Syntax::CaseIgnore, b"  Hello   World ", &c),
            Some(b"hello world".to_vec())
        );
        assert_eq!(
            normalize_value(Syntax::Integer, b" 0042 ", &c),
            Some(b"42".to_vec())
        );
        assert_eq!(normalize_value(Syntax::Integer, b"x", &c), None);
        assert_eq!(
            normalize_value(Syntax::Boolean, b"true", &c),
            Some(b"TRUE".to_vec())
        );
        assert_eq!(
            normalize_value(Syntax::Telephone, b"+33 1-23", &c),
            Some(b"+33123".to_vec())
        );
        assert_eq!(
            compare_normalized(Syntax::Integer, b"9", b"10"),
            Some(Ordering::Less)
        );
    }
}
