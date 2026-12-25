//! Transaction characteristics: the modes of `BEGIN`, `START TRANSACTION`, `SET TRANSACTION`
//! and `SET SESSION CHARACTERISTICS`, and what the persona refuses in a read-only transaction
//! or inside a block.
//!
//! The grammar and the settings it writes (`transaction_isolation`, `transaction_read_only`,
//! `transaction_deferrable` and their `default_` forms) are the protocol's mechanism; every
//! text, and the list of statements that count as writes, is persona data
//! ([`TransactionConfig`]).

use serde::{Deserialize, Serialize};

use crate::sqltok::{Token, TokenKind};

/// What the engine does with transaction characteristics. Absent from a persona: the modes of
/// `BEGIN` are accepted and ignored, and nothing is refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionConfig {
    /// Error key: the isolation level changes after a query of the block.
    pub isolation_after_query: String,
    /// Error key: a read-only transaction becomes read-write after a query.
    pub read_write_after_query: String,
    /// Error key: `DEFERRABLE` is set after a query.
    pub deferrable_after_query: String,
    /// Notice key: `SET TRANSACTION` outside a block.
    #[serde(default)]
    pub no_block_notice: Option<String>,
    /// Error key of a write in a read-only transaction (`{command}`).
    #[serde(default)]
    pub read_only_error: Option<String>,
    /// Words the rules' `start` words may have between them (`OR REPLACE`, `TEMP`…).
    #[serde(default)]
    pub skip_words: Vec<String>,
    /// Statements refused in a read-only transaction; the first rule that matches names the
    /// command.
    #[serde(default)]
    pub writes: Vec<StatementRule>,
    /// Error key of a statement that may not run inside a block (`{command}`).
    #[serde(default)]
    pub in_block_error: Option<String>,
    /// Statements that may not run inside a block.
    #[serde(default)]
    pub not_in_block: Vec<StatementRule>,
}

/// A statement recognised by its words.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatementRule {
    /// Leading words, lower case. Between them, the configuration's `skip_words` are passed
    /// over, and so is a list in parentheses behind the first one (`REINDEX (VERBOSE) …`).
    #[serde(default)]
    pub start: Vec<String>,
    /// Consecutive words or operators that appear somewhere in the statement, lower case.
    #[serde(default)]
    pub has: Vec<String>,
    /// Consecutive words or operators that must not appear.
    #[serde(default)]
    pub unless: Vec<String>,
    /// Consecutive words that appear outside all parentheses (`COPY t FROM`, not the `FROM`
    /// of a query inside them).
    #[serde(default)]
    pub top: Vec<String>,
    /// Nothing but skipped words and lists in parentheses follows the `start` words.
    #[serde(default)]
    pub exact: bool,
    /// A function called anywhere in the statement, lower case.
    #[serde(default)]
    pub call: Option<String>,
    /// The command's name in the error (`{command}`).
    pub command: String,
    /// For a `call` rule: the result column of `SELECT call(…)`, described before the error
    /// (the function raises it while the row is produced).
    #[serde(default)]
    pub column: Option<ColumnType>,
    /// The refusal is given only when the responder has no answer: another component may
    /// model the statement.
    #[serde(default)]
    pub unanswered: bool,
}

/// Type of a function's result column.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColumnType {
    /// Type OID.
    pub type_oid: u32,
    /// Type size.
    pub type_size: i16,
}

/// The index behind the list in parentheses that opens at `i`, or `i` if none does.
fn past_list(toks: &[Token], i: usize) -> usize {
    let mut depth = 0usize;
    let mut j = i;
    while let Some(t) = toks.get(j) {
        if t.is_punct("(") {
            depth = depth.saturating_add(1);
        } else if depth == 0 {
            return i;
        } else if t.is_punct(")") {
            depth -= 1;
            if depth == 0 {
                return j + 1;
            }
        }
        j += 1;
    }
    i
}

impl StatementRule {
    /// The index behind the `start` words, if the statement opens with them.
    fn past_start(&self, toks: &[Token], skip: &[String]) -> Option<usize> {
        let skipped = |i: usize| {
            toks.get(i)
                .is_some_and(|t| t.kind == TokenKind::Word && skip.contains(&t.value))
        };
        let mut i = 0usize;
        for (n, word) in self.start.iter().enumerate() {
            if n == 1 {
                i = past_list(toks, i);
            }
            while n > 0 && !toks.get(i).is_some_and(|t| t.is_word(word)) && skipped(i) {
                i += 1;
            }
            if !toks.get(i).is_some_and(|t| t.is_word(word)) {
                return None;
            }
            i += 1;
        }
        Some(i)
    }

    /// Every condition of the rule holds for these tokens (a rule without one never does).
    pub(crate) fn matches(&self, toks: &[Token], skip: &[String]) -> bool {
        if self.start.is_empty()
            && self.has.is_empty()
            && self.top.is_empty()
            && self.call.is_none()
        {
            return false;
        }
        let Some(mut rest) = self.past_start(toks, skip) else {
            return false;
        };
        if self.exact {
            loop {
                let next = past_list(toks, rest);
                if next > rest {
                    rest = next;
                } else if toks.get(rest).is_some_and(|t| {
                    t.is_punct(";") || (t.kind == TokenKind::Word && skip.contains(&t.value))
                }) {
                    rest += 1;
                } else {
                    break;
                }
            }
            if rest < toks.len() {
                return false;
            }
        }
        let same = |t: &Token, w: &String| {
            matches!(
                t.kind,
                TokenKind::Word | TokenKind::Operator | TokenKind::Punct
            ) && t.value == *w
        };
        let run = |words: &[String], at: &[Token]| words.iter().zip(at).all(|(w, t)| same(t, w));
        let holds = |words: &[String]| toks.windows(words.len()).any(|at| run(words, at));
        if (!self.has.is_empty() && !holds(&self.has))
            || (!self.unless.is_empty() && holds(&self.unless))
        {
            return false;
        }
        if !self.top.is_empty() {
            let mut depth = 0usize;
            let found = (0..toks.len()).any(|i| {
                if toks.get(i).is_some_and(|t| t.is_punct("(")) {
                    depth = depth.saturating_add(1);
                } else if toks.get(i).is_some_and(|t| t.is_punct(")")) {
                    depth = depth.saturating_sub(1);
                }
                depth == 0
                    && toks
                        .get(i..i.saturating_add(self.top.len()))
                        .is_some_and(|at| run(&self.top, at))
            });
            if !found {
                return false;
            }
        }
        self.call.as_deref().is_none_or(|f| {
            toks.windows(2).any(|w| {
                w.first().is_some_and(|t| t.is_word(f)) && w.get(1).is_some_and(|t| t.is_punct("("))
            })
        })
    }
}

/// The characteristics a statement names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Modes {
    /// Isolation level, as the setting shows it.
    pub isolation: Option<&'static str>,
    pub read_only: Option<bool>,
    pub deferrable: Option<bool>,
}

/// Where a list of modes stops being one: the index of the token, or the end of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ModeError {
    At(usize),
    End,
}

/// Parses `transaction_mode [, ...]` from `toks[from..]`; `required`: at least one.
pub(crate) fn parse_modes(toks: &[Token], from: usize, required: bool) -> Result<Modes, ModeError> {
    let mut m = Modes::default();
    let mut i = from;
    let word = |i: usize, w: &str| toks.get(i).is_some_and(|t| t.is_word(w));
    let bad = |i: usize| {
        if i < toks.len() {
            ModeError::At(i)
        } else {
            ModeError::End
        }
    };
    let mut wanted = required;
    loop {
        if i >= toks.len() {
            return if wanted { Err(ModeError::End) } else { Ok(m) };
        }
        if word(i, "isolation") {
            if !word(i + 1, "level") {
                return Err(bad(i + 1));
            }
            i += 2;
            let level = if word(i, "serializable") {
                i += 1;
                "serializable"
            } else if word(i, "repeatable") {
                if !word(i + 1, "read") {
                    return Err(bad(i + 1));
                }
                i += 2;
                "repeatable read"
            } else if word(i, "read") {
                let level = if word(i + 1, "committed") {
                    "read committed"
                } else if word(i + 1, "uncommitted") {
                    "read uncommitted"
                } else {
                    return Err(bad(i + 1));
                };
                i += 2;
                level
            } else {
                return Err(bad(i));
            };
            m.isolation = Some(level);
        } else if word(i, "read") {
            m.read_only = Some(if word(i + 1, "only") {
                true
            } else if word(i + 1, "write") {
                false
            } else {
                return Err(bad(i + 1));
            });
            i += 2;
        } else if word(i, "not") {
            if !word(i + 1, "deferrable") {
                return Err(bad(i + 1));
            }
            m.deferrable = Some(false);
            i += 2;
        } else if word(i, "deferrable") {
            m.deferrable = Some(true);
            i += 1;
        } else {
            return Err(bad(i));
        }
        wanted = false;
        if toks.get(i).is_some_and(|t| t.is_punct(",")) {
            i += 1;
            wanted = true;
        }
    }
}

/// The error variables of a syntax error at `at` in `raw`: the token as written and its
/// character position, both 1-based like the product's `P` field.
pub(crate) fn syntax_vars(raw: &str, toks: &[Token], at: ModeError) -> Vec<(String, String)> {
    let chars_before = |end: usize| raw.get(..end).map_or(0, |s| s.chars().count());
    let (token, position) = match at {
        ModeError::At(i) => match toks.get(i) {
            Some(t) => (
                raw.get(t.span.clone()).unwrap_or(&t.value).to_owned(),
                chars_before(t.span.start) + 1,
            ),
            None => (String::new(), raw.chars().count() + 1),
        },
        ModeError::End => (String::new(), raw.chars().count() + 1),
    };
    vec![
        ("token".into(), token),
        ("position".into(), position.to_string()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqltok::{Dialect, tokenize};

    fn toks(s: &str) -> Vec<Token> {
        tokenize(s.as_bytes(), &Dialect::POSTGRES, 100).tokens
    }

    #[test]
    fn modes_and_errors() {
        let t = toks("begin isolation level repeatable read, read only deferrable");
        let m = parse_modes(&t, 1, false);
        assert_eq!(
            m,
            Ok(Modes {
                isolation: Some("repeatable read"),
                read_only: Some(true),
                deferrable: Some(true),
            })
        );
        assert_eq!(parse_modes(&toks("begin"), 1, false), Ok(Modes::default()));
        assert_eq!(parse_modes(&toks("set x"), 2, true), Err(ModeError::End));
        for (sql, at) in [
            ("begin isolation level chaos", ModeError::At(3)),
            ("begin isolation level", ModeError::End),
            ("begin read", ModeError::End),
            ("begin nosuch", ModeError::At(1)),
            ("begin isolation serializable", ModeError::At(2)),
            ("begin read only,", ModeError::End),
        ] {
            assert_eq!(parse_modes(&toks(sql), 1, false), Err(at), "{sql}");
        }
        let raw = "BEGIN ISOLATION LEVEL CHAOS";
        assert_eq!(
            syntax_vars(raw, &toks(raw), ModeError::At(3)),
            vec![
                ("token".to_owned(), "CHAOS".to_owned()),
                ("position".to_owned(), "23".to_owned()),
            ]
        );
    }

    #[test]
    fn rules_match_words_calls_and_sequences() {
        let rule = |start: &[&str], has: &[&str], call: Option<&str>| StatementRule {
            start: start.iter().map(|s| (*s).to_owned()).collect(),
            has: has.iter().map(|s| (*s).to_owned()).collect(),
            call: call.map(str::to_owned),
            command: "X".into(),
            ..StatementRule::default()
        };
        assert!(rule(&["copy"], &["from"], None).matches(&toks("COPY t FROM STDIN"), &[]));
        assert!(!rule(&["copy"], &["from"], None).matches(&toks("COPY t TO STDOUT"), &[]));
        assert!(
            rule(&["select"], &["for", "update"], None).matches(&toks("select 1 for update"), &[])
        );
        assert!(rule(&[], &[], Some("nextval")).matches(&toks("select nextval ('s')"), &[]));
        assert!(!rule(&[], &[], Some("nextval")).matches(&toks("select 'nextval('"), &[]));
        assert!(!rule(&[], &[], None).matches(&toks("select 1"), &[]));

        let skip = ["or", "replace", "temp", "unique"].map(str::to_owned);
        let view = rule(&["create", "view"], &[], None);
        assert!(view.matches(&toks("CREATE OR REPLACE TEMP VIEW v AS SELECT 1"), &skip));
        assert!(!view.matches(&toks("CREATE OR REPLACE FUNCTION f()"), &skip));
        let analyze = rule(&["explain", "delete"], &["analyze"], None);
        assert!(analyze.matches(&toks("EXPLAIN (ANALYZE, BUFFERS) DELETE FROM t"), &skip));
        let copy = StatementRule {
            top: vec!["from".into()],
            ..rule(&["copy"], &[], None)
        };
        assert!(copy.matches(&toks("COPY t (a, b) FROM STDIN"), &[]));
        assert!(!copy.matches(&toks("COPY (SELECT a FROM t) TO STDOUT"), &[]));
        let bare = StatementRule {
            exact: true,
            ..rule(&["cluster"], &[], None)
        };
        let skip = ["verbose".to_owned()];
        for q in ["CLUSTER", "CLUSTER VERBOSE", "CLUSTER (VERBOSE);"] {
            assert!(bare.matches(&toks(q), &skip), "{q}");
        }
        assert!(!bare.matches(&toks("CLUSTER t USING i"), &skip));
    }
}
