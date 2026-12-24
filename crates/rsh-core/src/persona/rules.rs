//! Consistency rules as data: what a product's facts imply about each other, written in a
//! descriptor that comes with the captured profile, and checked by [`check_rules`]. No
//! product is known to the code: the rules say which fact decides which.
//!
//! ```yaml
//! rules:
//!   - id: build-of-version
//!     message: the build does not ship with this version
//!     when:
//!       - { path: facts.appliance.version, equals: "9.9.1" }
//!     require:
//!       - { path: facts.appliance.build, one_of: ["0101", "0102"] }
//!       - { path: os.release_date, not_after: "2024-05-01T00:00:00Z" }
//! ```
//!
//! A rule applies when every condition of `when` holds (none: always), and is broken when a
//! condition of `require` does not. A path is dotted into the persona (`os.build`,
//! `facts.appliance.serial`, `accounts.0.username`); `*` stands for every element of an array
//! (or every value of a map), and a condition on such a path holds when it holds for each of
//! them (so a path over an empty array holds). A value that is not there fails every test but
//! `exists: false`. The tree is the one [`Persona::facts`] gives.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::Persona;
use super::check::{Finding, FindingCode, FindingSeverity};
use crate::timestamp::Timestamp;

/// Largest rules document.
const MAX_DOCUMENT: usize = 1 << 20;
/// Most rules of one set.
const MAX_RULES: usize = 2_000;
/// Most conditions of one list of a rule.
const MAX_CONDITIONS: usize = 64;
/// Longest path, pattern or identifier.
const MAX_TEXT: usize = 256;
/// Most values of `one_of`.
const MAX_VALUES: usize = 1_000;
/// Longest value text tested against a pattern or quoted in a finding.
const MAX_VALUE: usize = 4_096;

/// Why a rules document is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RulesError {
    /// The document is over 1 MiB.
    #[error("rules document of {0} bytes exceeds the 1 MiB limit")]
    TooLarge(usize),
    /// Not a rules document.
    #[error("{path}: {message}")]
    Parse {
        /// Dotted path of the offending field.
        path: String,
        /// What is wrong.
        message: String,
    },
    /// A rule that cannot be applied.
    #[error("rule `{rule}`: {message}")]
    Invalid {
        /// Its identifier.
        rule: String,
        /// What is wrong.
        message: String,
    },
}

/// A set of rules.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsistencyRules {
    /// The rules, applied in order.
    #[serde(default)]
    pub rules: Vec<ConsistencyRule>,
}

/// One rule.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsistencyRule {
    /// Identifier, unique in the set.
    pub id: String,
    /// How serious a broken rule is (`error` by default).
    #[serde(default = "error_severity")]
    pub severity: FindingSeverity,
    /// Conditions under which the rule applies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when: Vec<Condition>,
    /// What must then hold.
    pub require: Vec<Condition>,
    /// Said in the finding.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

fn error_severity() -> FindingSeverity {
    FindingSeverity::Error
}

/// Tests of the value at `path`; every test given must hold.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    /// Dotted path into the persona.
    pub path: String,
    /// The value is there (`false`: is not).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exists: Option<bool>,
    /// The value is this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equals: Option<Value>,
    /// The value is one of these.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub one_of: Option<Vec<Value>>,
    /// The value, as text, matches this pattern (`*` any run, `?` one character, case
    /// counts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub like: Option<String>,
    /// The value is the same as the one at this path (text compared without case).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_as: Option<String>,
    /// A number at least this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_least: Option<f64>,
    /// A number at most this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_most: Option<f64>,
    /// A version at least this: the runs of digits are compared, left to right, a missing one
    /// being zero (`7.2.10` is above `7.2.9`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_at_least: Option<String>,
    /// A version at most this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_at_most: Option<String>,
    /// A time not before this: an RFC 3339 time, `now`, or `@path` of another fact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    /// A time not after this (as `not_before`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
}

impl ConsistencyRules {
    /// Reads a rules document and checks every rule of it.
    pub fn from_yaml_str(text: &str) -> Result<Self, RulesError> {
        if text.len() > MAX_DOCUMENT {
            return Err(RulesError::TooLarge(text.len()));
        }
        let de = serde_yaml_ng::Deserializer::from_str(text);
        let rules: Self = serde_path_to_error::deserialize(de).map_err(|e| RulesError::Parse {
            path: e.path().to_string(),
            message: e.into_inner().to_string(),
        })?;
        rules.validate()?;
        Ok(rules)
    }

    /// Checks that every rule can be applied.
    pub fn validate(&self) -> Result<(), RulesError> {
        if self.rules.len() > MAX_RULES {
            return Err(RulesError::Invalid {
                rule: String::new(),
                message: format!("more than {MAX_RULES} rules"),
            });
        }
        let mut ids = BTreeSet::new();
        for r in &self.rules {
            let bad = |message: String| RulesError::Invalid {
                rule: clip(&r.id),
                message,
            };
            if r.id.is_empty() || r.id.len() > MAX_TEXT {
                return Err(bad("the identifier must have 1 to 256 bytes".into()));
            }
            if !ids.insert(r.id.as_str()) {
                return Err(bad("the identifier is used twice".into()));
            }
            if r.require.is_empty() {
                return Err(bad("nothing is required".into()));
            }
            if r.when.len() > MAX_CONDITIONS || r.require.len() > MAX_CONDITIONS {
                return Err(bad(format!("more than {MAX_CONDITIONS} conditions")));
            }
            for c in r.when.iter().chain(&r.require) {
                c.validate().map_err(bad)?;
            }
        }
        Ok(())
    }
}

impl Condition {
    fn validate(&self) -> Result<(), String> {
        let text_ok = |s: &str| !s.is_empty() && s.len() <= MAX_TEXT;
        if !text_ok(&self.path) {
            return Err("a path of 1 to 256 bytes is needed".into());
        }
        let tests = [
            self.exists.is_some(),
            self.equals.is_some(),
            self.one_of.is_some(),
            self.like.is_some(),
            self.same_as.is_some(),
            self.at_least.is_some(),
            self.at_most.is_some(),
            self.version_at_least.is_some(),
            self.version_at_most.is_some(),
            self.not_before.is_some(),
            self.not_after.is_some(),
        ];
        if !tests.contains(&true) {
            return Err(format!("{}: no test", self.path));
        }
        if self.one_of.as_ref().is_some_and(|v| v.len() > MAX_VALUES) {
            return Err(format!("{}: more than {MAX_VALUES} values", self.path));
        }
        for text in [&self.like, &self.same_as].into_iter().flatten() {
            if !text_ok(text) {
                return Err(format!("{}: a text of 1 to 256 bytes is needed", self.path));
            }
        }
        for v in [&self.version_at_least, &self.version_at_most]
            .into_iter()
            .flatten()
        {
            if !text_ok(v) || digit_runs(v).is_empty() {
                return Err(format!("{}: `{}` is not a version", self.path, clip(v)));
            }
        }
        for when in [&self.not_before, &self.not_after].into_iter().flatten() {
            if when != "now" && !when.starts_with('@') && Timestamp::parse(when).is_err() {
                return Err(format!(
                    "{}: `{}` is not a time, `now` or `@path`",
                    self.path,
                    clip(when)
                ));
            }
        }
        Ok(())
    }
}

/// The values `path` stands for in `tree`: `None` for one that is not there. Each step goes
/// from nodes to their children, so there are never more values than the tree has nodes.
fn resolve<'a>(tree: &'a Value, path: &str) -> Vec<Option<&'a Value>> {
    let mut nodes: Vec<Option<&Value>> = vec![Some(tree)];
    for segment in path.split('.') {
        let mut next = Vec::new();
        for node in nodes {
            match (node, segment) {
                (Some(Value::Array(items)), "*") => next.extend(items.iter().map(Some)),
                (Some(Value::Object(map)), "*") => next.extend(map.values().map(Some)),
                (Some(Value::Object(map)), key) => next.push(map.get(key)),
                (Some(Value::Array(items)), key) => {
                    next.push(key.parse::<usize>().ok().and_then(|i| items.get(i)));
                }
                _ => next.push(None),
            }
        }
        nodes = next;
    }
    nodes
}

fn as_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn digit_runs(s: &str) -> Vec<u64> {
    s.split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .map(|p| p.parse().unwrap_or(u64::MAX))
        .collect()
}

fn version_cmp(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    let n = a.len().max(b.len());
    (0..n)
        .map(|i| {
            let (x, y) = (
                a.get(i).copied().unwrap_or(0),
                b.get(i).copied().unwrap_or(0),
            );
            x.cmp(&y)
        })
        .find(|o| o.is_ne())
        .unwrap_or(std::cmp::Ordering::Equal)
}

/// Whether `text` matches `pattern` (`*`, `?`), without backtracking beyond the last `*`.
fn like(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut i, mut j) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while j < t.len() {
        match p.get(i) {
            Some('*') => {
                star = Some((i, j));
                i += 1;
            }
            Some(&c) if c == '?' || t.get(j) == Some(&c) => {
                i += 1;
                j += 1;
            }
            _ => match star {
                // The last `*` takes one more character.
                Some((at, taken)) => {
                    i = at + 1;
                    j = taken + 1;
                    star = Some((at, taken + 1));
                }
                None => return false,
            },
        }
    }
    p.get(i..)
        .is_some_and(|rest| rest.iter().all(|c| *c == '*'))
}

struct Context<'a> {
    tree: &'a Value,
    now: Timestamp,
}

impl Context<'_> {
    fn time(&self, of: &str) -> Option<Timestamp> {
        if of == "now" {
            return Some(self.now);
        }
        if let Some(path) = of.strip_prefix('@') {
            let v = resolve(self.tree, path).into_iter().next().flatten()?;
            return v.as_str().and_then(|s| Timestamp::parse(s).ok());
        }
        Timestamp::parse(of).ok()
    }

    /// Whether every test of `c` holds for one value.
    fn holds_for(&self, c: &Condition, value: Option<&Value>) -> bool {
        let value = value.filter(|v| !v.is_null());
        if let Some(exists) = c.exists
            && exists != value.is_some()
        {
            return false;
        }
        let others = c.equals.is_some()
            || c.one_of.is_some()
            || c.like.is_some()
            || c.same_as.is_some()
            || c.at_least.is_some()
            || c.at_most.is_some()
            || c.version_at_least.is_some()
            || c.version_at_most.is_some()
            || c.not_before.is_some()
            || c.not_after.is_some();
        let Some(v) = value else {
            return !others;
        };
        let number = v.as_f64();
        let text = as_text(v).filter(|t| t.len() <= MAX_VALUE);
        let time = v.as_str().and_then(|s| Timestamp::parse(s).ok());
        let version = text.as_deref().map(digit_runs).filter(|d| !d.is_empty());
        let same = |x: &Value, y: &Value| match (x.as_f64(), y.as_f64()) {
            (Some(a), Some(b)) => a == b,
            _ => x == y,
        };
        c.equals.as_ref().is_none_or(|e| same(v, e))
            && c.one_of
                .as_ref()
                .is_none_or(|any| any.iter().any(|e| same(v, e)))
            && c.like
                .as_ref()
                .is_none_or(|p| text.as_deref().is_some_and(|t| like(p, t)))
            && c.same_as.as_ref().is_none_or(|path| {
                let other = resolve(self.tree, path).into_iter().next().flatten();
                other.is_some_and(|o| match (as_text(o), text.as_deref()) {
                    (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                    _ => o == v,
                })
            })
            && c.at_least.is_none_or(|n| number.is_some_and(|x| x >= n))
            && c.at_most.is_none_or(|n| number.is_some_and(|x| x <= n))
            && c.version_at_least.as_ref().is_none_or(|w| {
                version
                    .as_deref()
                    .is_some_and(|x| version_cmp(x, &digit_runs(w)).is_ge())
            })
            && c.version_at_most.as_ref().is_none_or(|w| {
                version
                    .as_deref()
                    .is_some_and(|x| version_cmp(x, &digit_runs(w)).is_le())
            })
            && c.not_before
                .as_ref()
                .is_none_or(|w| time.zip(self.time(w)).is_some_and(|(x, bound)| x >= bound))
            && c.not_after
                .as_ref()
                .is_none_or(|w| time.zip(self.time(w)).is_some_and(|(x, bound)| x <= bound))
    }

    /// Whether `c` holds; when not, the value that fails it.
    fn check<'b>(&'b self, c: &Condition) -> Result<(), Option<&'b Value>> {
        let values = resolve(self.tree, &c.path);
        // Every element of a `*` path; none at all is nothing to disagree with.
        for value in values {
            if !self.holds_for(c, value) {
                return Err(value);
            }
        }
        Ok(())
    }
}

/// Said instead of a value a finding does not quote.
const NOT_SHOWN: &str = "(not shown)";

/// Whether the name of a field says that it holds a password or a secret.
fn secret_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["password", "passwd", "secret", "key"]
        .iter()
        .any(|word| name.contains(word))
}

/// `v` with the value of every field of a password or a secret replaced, however deep.
fn masked(v: &Value) -> Value {
    match v {
        Value::Array(items) => Value::Array(items.iter().map(masked).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(name, v)| {
                    let v = if secret_name(name) {
                        Value::String(NOT_SHOWN.into())
                    } else {
                        masked(v)
                    };
                    (name.clone(), v)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// A value as a finding quotes it: clipped, and never the value of a password or a secret,
/// whether the path names that field or a part of the persona around it.
fn quote(path: &str, value: Option<&Value>) -> String {
    if path.split('.').any(secret_name) {
        return NOT_SHOWN.into();
    }
    value.map_or_else(|| "nothing".into(), |v| clip(&masked(v).to_string()))
}

fn clip(s: &str) -> String {
    s.chars().take(80).collect()
}

/// The rules of `rules` that `persona` breaks, at `now`. Add them to what
/// [`super::check`] finds.
pub fn check_rules(persona: &Persona, rules: &ConsistencyRules, now: Timestamp) -> Vec<Finding> {
    // The tree `Persona::facts` gives, derived values (`host.fqdn`) included.
    let tree = persona.facts();
    let context = Context { tree: &tree, now };
    let mut out = Vec::new();
    for rule in &rules.rules {
        if rule.when.iter().any(|c| context.check(c).is_err()) {
            continue;
        }
        for c in &rule.require {
            if let Err(value) = context.check(c) {
                out.push(Finding {
                    code: FindingCode::RuleViolated,
                    severity: rule.severity,
                    path: c.path.clone(),
                    message: format!(
                        "rule `{}`: {}{} is {}",
                        rule.id,
                        if rule.message.is_empty() {
                            String::new()
                        } else {
                            format!("{}; ", rule.message)
                        },
                        c.path,
                        quote(&c.path, value)
                    ),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn patterns_match_without_runaway_backtracking() {
        assert!(like("FG1*F", "FG100F"));
        assert!(like("*", ""));
        assert!(like("a?c*", "abcdef"));
        assert!(!like("a?c", "abcd"));
        assert!(!like("x*", "Xy"));
        // Many stars against a long miss stay cheap.
        let pattern = "a*".repeat(100) + "b";
        assert!(!like(&pattern, &"a".repeat(MAX_VALUE)));
    }

    #[test]
    fn versions_compare_by_their_numbers() {
        let v = |s| digit_runs(s);
        assert!(version_cmp(&v("7.2.10"), &v("7.2.9")).is_gt());
        assert!(version_cmp(&v("7.2"), &v("7.2.0")).is_eq());
        assert!(version_cmp(&v("10.0.19041"), &v("10.0.17763")).is_gt());
        assert!(version_cmp(&v("v1 build 2"), &v("1.3")).is_lt());
    }

    #[test]
    fn a_finding_never_quotes_a_password_or_a_secret() {
        let value = serde_json::json!([
            { "username": "admin", "password": "Northwind2023!", "honey": true },
            { "extra": { "Secret_Token": "tok-9137", "apikey": "k-5521" } }
        ]);
        for path in ["accounts", "accounts.*", "accounts.0"] {
            let said = quote(path, Some(&value));
            for hidden in ["Northwind2023!", "tok-9137", "k-5521"] {
                assert!(!said.contains(hidden), "{path}: {said}");
            }
            assert!(said.contains("admin"), "{said}");
        }
        assert_eq!(quote("accounts.0.password", Some(&value)), NOT_SHOWN);
    }

    proptest! {
        #[test]
        fn patterns_and_paths_do_not_panic(p in ".{0,40}", t in ".{0,60}") {
            let _ = like(&p, &t);
            let tree = serde_json::json!({ "a": [ { "b": t.clone() } ], "c": { "d": p.clone() } });
            let _ = resolve(&tree, &p);
        }

        #[test]
        fn a_pattern_without_wildcards_matches_only_itself(a in "[a-z0-9.]{0,12}", b in "[a-z0-9.]{0,12}") {
            prop_assert_eq!(like(&a, &b), a == b);
        }

        #[test]
        fn rules_from_arbitrary_text_do_not_panic(text in ".{0,200}") {
            let _ = ConsistencyRules::from_yaml_str(&text);
        }
    }
}
