//! Recognition of directory-enumeration shapes in search requests, as neutral facts for a
//! later attribution stage.
//!
//! The table is data ([`EnumerationShapes`], YAML). A shape matches when any of its
//! `match_any` matchers and all of its `match_all` matchers hold for the request. Matchers
//! look at filter leaves (polarity ignored), requested attributes, scope and base. Every
//! shape carries `heuristic: true` unless it was validated against captured tool traffic.
//!
//! [`HEURISTIC_SHAPES_YAML`] is a starting table written from public descriptions of common
//! tooling; it is unverified and marked as such.

use serde::{Deserialize, Serialize};

use crate::filter::Filter;
use crate::msg::SearchRequest;
use crate::schema::{base_name, parse_int};

/// A heuristic starting table (UNVERIFIED — not captured from a reference system).
pub const HEURISTIC_SHAPES_YAML: &str =
    include_str!("../descriptors/heuristic-enumeration-shapes.yaml");

/// One condition on a search request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Matcher {
    /// A presence item on the attribute.
    Present(String),
    /// An equality (or approximate) item on the attribute, with one of `values`
    /// (case-insensitive; empty means any value).
    Equality {
        attribute: String,
        #[serde(default)]
        values: Vec<String>,
    },
    /// A substrings item on the attribute.
    Substring(String),
    /// An ordering item on the attribute.
    Ordering(String),
    /// An extensible item, optionally restricted by attribute, rule and asserted bits (all
    /// of `bits` set in the assertion value).
    Extensible {
        #[serde(default)]
        attribute: Option<String>,
        #[serde(default)]
        rule: Option<String>,
        #[serde(default)]
        bits: Option<i64>,
    },
    /// The attribute is requested by name.
    RequestedAttribute(String),
    /// The base DN contains this text (case-insensitive).
    BaseContains(String),
    /// The base DN is exactly this text (case-insensitive).
    BaseIs(String),
    /// The scope is this value (0 base, 1 one-level, 2 subtree).
    Scope(i64),
}

/// One shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shape {
    pub id: String,
    pub description: String,
    pub heuristic: bool,
    #[serde(default)]
    pub match_any: Vec<Matcher>,
    #[serde(default)]
    pub match_all: Vec<Matcher>,
}

/// The table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnumerationShapes {
    pub shapes: Vec<Shape>,
}

/// A table that does not load.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("enumeration shapes: {0}")]
pub struct ShapesError(pub String);

fn eq_ci(a: &[u8], b: &str) -> bool {
    a.eq_ignore_ascii_case(b.as_bytes())
}

fn attr_is(desc: &[u8], want: &str) -> bool {
    base_name(&String::from_utf8_lossy(desc)) == want.to_ascii_lowercase()
}

impl Matcher {
    fn matches(&self, req: &SearchRequest, leaves: &[&Filter]) -> bool {
        match self {
            Matcher::Present(a) => leaves
                .iter()
                .any(|l| matches!(l, Filter::Present(x) if attr_is(x, a))),
            Matcher::Equality { attribute, values } => leaves.iter().any(|l| match l {
                Filter::Equality(ava) | Filter::Approx(ava) => {
                    attr_is(&ava.attribute, attribute)
                        && (values.is_empty() || values.iter().any(|v| eq_ci(&ava.value, v)))
                }
                _ => false,
            }),
            Matcher::Substring(a) => leaves
                .iter()
                .any(|l| matches!(l, Filter::Substrings(s) if attr_is(&s.attribute, a))),
            Matcher::Ordering(a) => leaves.iter().any(|l| match l {
                Filter::GreaterOrEqual(ava) | Filter::LessOrEqual(ava) => {
                    attr_is(&ava.attribute, a)
                }
                _ => false,
            }),
            Matcher::Extensible {
                attribute,
                rule,
                bits,
            } => leaves.iter().any(|l| match l {
                Filter::Extensible(e) => {
                    attribute
                        .as_ref()
                        .is_none_or(|a| e.attribute.as_ref().is_some_and(|x| attr_is(x, a)))
                        && rule
                            .as_ref()
                            .is_none_or(|r| e.rule.as_ref().is_some_and(|x| eq_ci(x, r)))
                        && bits.is_none_or(|b| {
                            parse_int(&e.value).is_some_and(|v| v & i128::from(b) == i128::from(b))
                        })
                }
                _ => false,
            }),
            Matcher::RequestedAttribute(a) => req.attributes.iter().any(|x| attr_is(x, a)),
            Matcher::BaseContains(t) => String::from_utf8_lossy(&req.base)
                .to_lowercase()
                .contains(&t.to_lowercase()),
            Matcher::BaseIs(t) => String::from_utf8_lossy(&req.base).eq_ignore_ascii_case(t),
            Matcher::Scope(s) => req.scope == *s,
        }
    }
}

impl EnumerationShapes {
    /// Loads a YAML table.
    pub fn from_yaml(text: &str) -> Result<Self, ShapesError> {
        let t: EnumerationShapes =
            crate::yaml::from_str(text).map_err(|e| ShapesError(e.to_string()))?;
        for s in &t.shapes {
            if s.id.is_empty() || (s.match_any.is_empty() && s.match_all.is_empty()) {
                return Err(ShapesError(format!("shape {:?} has no matcher", s.id)));
            }
        }
        Ok(t)
    }

    /// The heuristic starting table.
    pub fn heuristic_defaults() -> Result<Self, ShapesError> {
        Self::from_yaml(HEURISTIC_SHAPES_YAML)
    }

    /// Ids of the shapes `req` matches.
    pub fn classify(&self, req: &SearchRequest) -> Vec<String> {
        let mut leaves = Vec::new();
        req.filter.for_each_leaf(&mut |l| leaves.push(l));
        self.shapes
            .iter()
            .filter(|s| {
                (s.match_any.is_empty() || s.match_any.iter().any(|m| m.matches(req, &leaves)))
                    && s.match_all.iter().all(|m| m.matches(req, &leaves))
            })
            .map(|s| s.id.clone())
            .collect()
    }
}
