//! Matching of incoming statements against recorded exchanges.
//!
//! Five rule kinds, tried in this order of precedence:
//!
//! 1. `exact` — the statement text, byte for byte (surrounding whitespace and the terminating
//!    `;` removed by the statement splitter);
//! 2. `normalized` — the normalised text (comments removed, whitespace collapsed, keywords and
//!    unquoted identifiers lower-cased, strings re-quoted canonically);
//! 3. `normalized_literals` — as `normalized`, with every literal and parameter replaced by `?`;
//! 4. `prefix` — the normalised text starts with the (normalised) prefix;
//! 5. `pattern` — a regular expression over the normalised text; its capture groups are
//!    available to substitutions as `{match.1}`, `{match.2}`…
//!
//! Within one kind, rules are tried in descriptor order.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::sqltok::{Dialect, normalize_text};

/// How an exchange is matched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum MatchRule {
    /// Exact statement text.
    Exact(String),
    /// Normalised text equal to the normalised form of this text.
    Normalized(String),
    /// Normalised text with literals as `?` equal to that form of this text.
    NormalizedLiterals(String),
    /// Normalised text starting with the normalised form of this text.
    Prefix(String),
    /// Regular expression over the normalised text.
    Pattern(String),
}

/// The forms of one statement that rules are matched against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementForms<'a> {
    /// Statement text as received (trimmed).
    pub raw: &'a str,
    /// Normalised text.
    pub normalized: &'a str,
    /// Normalised text with literals as `?`.
    pub normalized_literals: &'a str,
}

/// A candidate found by [`MatchIndex::candidates`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// Index of the exchange in the descriptor.
    pub index: usize,
    /// Capture groups of a `pattern` rule (group 1 first).
    pub captures: Vec<String>,
}

/// Index over the rules of a descriptor.
#[derive(Debug, Default)]
pub struct MatchIndex {
    exact: HashMap<String, Vec<usize>>,
    normalized: HashMap<String, Vec<usize>>,
    literals: HashMap<String, Vec<usize>>,
    prefixes: Vec<(String, usize)>,
    patterns: Vec<(regex::Regex, usize)>,
}

const MAX_RULE_TOKENS: usize = 100_000;
const MAX_PATTERN_INPUT: usize = 256 * 1024;

impl MatchIndex {
    /// Builds the index. Returns the position and reason of the first bad rule.
    pub fn build<'a>(
        rules: impl IntoIterator<Item = &'a MatchRule>,
        dialect: &Dialect,
    ) -> Result<Self, (usize, String)> {
        let mut ix = MatchIndex::default();
        for (i, r) in rules.into_iter().enumerate() {
            match r {
                MatchRule::Exact(s) => ix.exact.entry(s.clone()).or_default().push(i),
                MatchRule::Normalized(s) => ix
                    .normalized
                    .entry(normalize_text(s, dialect, false, MAX_RULE_TOKENS))
                    .or_default()
                    .push(i),
                MatchRule::NormalizedLiterals(s) => ix
                    .literals
                    .entry(normalize_text(s, dialect, true, MAX_RULE_TOKENS))
                    .or_default()
                    .push(i),
                MatchRule::Prefix(s) => {
                    let p = normalize_text(s, dialect, false, MAX_RULE_TOKENS);
                    if p.is_empty() {
                        return Err((i, "empty prefix".into()));
                    }
                    ix.prefixes.push((p, i));
                }
                MatchRule::Pattern(p) => {
                    let re = regex::RegexBuilder::new(p)
                        .size_limit(1 << 20)
                        .build()
                        .map_err(|e| (i, e.to_string()))?;
                    ix.patterns.push((re, i));
                }
            }
        }
        Ok(ix)
    }

    /// Candidates for a statement, in precedence order.
    pub fn candidates(&self, s: &StatementForms<'_>) -> Vec<Candidate> {
        let mut out = Vec::new();
        let plain = |v: Option<&Vec<usize>>, out: &mut Vec<Candidate>| {
            for &index in v.into_iter().flatten() {
                out.push(Candidate {
                    index,
                    captures: Vec::new(),
                });
            }
        };
        plain(self.exact.get(s.raw), &mut out);
        plain(self.normalized.get(s.normalized), &mut out);
        plain(self.literals.get(s.normalized_literals), &mut out);
        for (p, index) in &self.prefixes {
            if s.normalized.starts_with(p.as_str()) {
                out.push(Candidate {
                    index: *index,
                    captures: Vec::new(),
                });
            }
        }
        if s.normalized.len() <= MAX_PATTERN_INPUT {
            for (re, index) in &self.patterns {
                if let Some(c) = re.captures(s.normalized) {
                    let captures = c
                        .iter()
                        .skip(1)
                        .map(|m| m.map(|m| m.as_str().to_owned()).unwrap_or_default())
                        .collect();
                    out.push(Candidate {
                        index: *index,
                        captures,
                    });
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precedence_and_captures() {
        let rules = [
            MatchRule::Pattern(r"^select \* from (\w+)$".into()),
            MatchRule::Prefix("SELECT * FROM".into()),
            MatchRule::NormalizedLiterals("select * from t where id = 7".into()),
            MatchRule::Normalized("SELECT  *  FROM t WHERE id = 1".into()),
            MatchRule::Exact("select * from t where id = 1".into()),
        ];
        let ix = MatchIndex::build(&rules, &Dialect::POSTGRES).unwrap();
        let raw = "select * from t where id = 1";
        let n = normalize_text(raw, &Dialect::POSTGRES, false, 100);
        let l = normalize_text(raw, &Dialect::POSTGRES, true, 100);
        let c = ix.candidates(&StatementForms {
            raw,
            normalized: &n,
            normalized_literals: &l,
        });
        let order: Vec<usize> = c.iter().map(|c| c.index).collect();
        assert_eq!(order, vec![4, 3, 2, 1]);

        let raw = "SELECT * FROM accounts";
        let n = normalize_text(raw, &Dialect::POSTGRES, false, 100);
        let l = normalize_text(raw, &Dialect::POSTGRES, true, 100);
        let c = ix.candidates(&StatementForms {
            raw,
            normalized: &n,
            normalized_literals: &l,
        });
        assert_eq!(c[0].index, 1);
        assert_eq!(c[1].index, 0);
        assert_eq!(c[1].captures, vec!["accounts".to_owned()]);
    }

    #[test]
    fn bad_rules() {
        assert!(MatchIndex::build(&[MatchRule::Pattern("(".into())], &Dialect::POSTGRES).is_err());
        assert!(MatchIndex::build(&[MatchRule::Prefix("  ".into())], &Dialect::POSTGRES).is_err());
    }
}
