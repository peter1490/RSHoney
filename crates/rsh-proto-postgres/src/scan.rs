//! What PostgreSQL's parser refuses before anything runs: lexical errors (unterminated
//! strings, identifiers and comments, zero-length identifiers, junk after numbers),
//! unbalanced parentheses, and statements that stop short.
//!
//! The rules follow the product's scanner; every error text is a persona error
//! ([`Problem::key`]). A persona without a key does not report that problem.

use crate::sqltok::{Token, TokenKind};

/// A problem the parser would report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Problem {
    UnterminatedString,
    UnterminatedIdentifier,
    UnterminatedComment,
    UnterminatedDollar,
    UnterminatedHex,
    UnterminatedBit,
    ZeroLengthIdentifier,
    TrailingJunk,
    TrailingJunkParameter,
    InvalidHex,
    InvalidOctal,
    InvalidBinary,
    Syntax,
    EndOfInput,
}

impl Problem {
    /// The persona error key.
    pub(crate) fn key(self) -> &'static str {
        match self {
            Self::UnterminatedString => "lex_unterminated_string",
            Self::UnterminatedIdentifier => "lex_unterminated_identifier",
            Self::UnterminatedComment => "lex_unterminated_comment",
            Self::UnterminatedDollar => "lex_unterminated_dollar",
            Self::UnterminatedHex => "lex_unterminated_hex",
            Self::UnterminatedBit => "lex_unterminated_bit",
            Self::ZeroLengthIdentifier => "lex_zero_length_identifier",
            Self::TrailingJunk => "lex_trailing_junk",
            Self::TrailingJunkParameter => "lex_trailing_junk_parameter",
            Self::InvalidHex => "lex_invalid_hex",
            Self::InvalidOctal => "lex_invalid_octal",
            Self::InvalidBinary => "lex_invalid_binary",
            Self::Syntax => "syntax_error",
            Self::EndOfInput => "syntax_error_end",
        }
    }
}

/// A problem and the bytes of the token it is reported at (empty at the end of input).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Found {
    pub problem: Problem,
    pub start: usize,
    pub end: usize,
}

impl Found {
    fn new(problem: Problem, start: usize, end: usize) -> Option<Self> {
        Some(Self {
            problem,
            start,
            end,
        })
    }

    /// The error's variables: `token` as written and `position` in characters, from 1.
    pub(crate) fn vars(&self, query: &[u8], max_token: usize) -> Vec<(String, String)> {
        let before = query.get(..self.start).unwrap_or(query);
        let position = before.iter().filter(|b| (**b & 0xc0) != 0x80).count() + 1;
        let token = query.get(self.start..self.end).unwrap_or_default();
        let token = String::from_utf8_lossy(token.get(..max_token).unwrap_or(token)).into_owned();
        vec![
            ("token".into(), token),
            ("position".into(), position.to_string()),
        ]
    }
}

fn ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

fn ident_cont(b: u8) -> bool {
    ident_start(b) || b.is_ascii_digit() || b == b'$'
}

struct Scanner<'a> {
    q: &'a [u8],
    pos: usize,
}

impl Scanner<'_> {
    fn at(&self, i: usize) -> u8 {
        self.q.get(i).copied().unwrap_or(0)
    }

    fn ident_end(&self, mut i: usize) -> usize {
        while i < self.q.len() && ident_cont(self.at(i)) {
            i += 1;
        }
        i
    }

    /// The end of a quoted token that opens at `open`, or `None` if it never closes.
    fn quoted_end(&self, open: usize, quote: u8, escapes: bool) -> Option<usize> {
        let mut i = open + 1;
        while i < self.q.len() {
            let b = self.at(i);
            if escapes && b == b'\\' {
                i += 2;
                continue;
            }
            if b == quote {
                if self.at(i + 1) == quote {
                    i += 2;
                    continue;
                }
                return Some(i + 1);
            }
            i += 1;
        }
        None
    }

    /// Digits of a base, with single underscores between them.
    fn digits(&self, mut i: usize, radix: u32, leading_underscore: bool) -> usize {
        let digit = |i: usize| char::from(self.at(i)).is_digit(radix);
        if leading_underscore && self.at(i) == b'_' && digit(i + 1) {
            i += 1;
        }
        while digit(i) || (self.at(i) == b'_' && i > 0 && digit(i + 1) && digit(i - 1)) {
            i += 1;
        }
        i
    }

    /// Reads a number at `pos`. Errors are the product's junk and invalid-integer ones.
    fn number(&mut self) -> Option<Found> {
        let start = self.pos;
        let prefix = [
            (b'x', 16, Problem::InvalidHex),
            (b'o', 8, Problem::InvalidOctal),
            (b'b', 2, Problem::InvalidBinary),
        ];
        if self.at(start) == b'0'
            && let Some(&(_, radix, invalid)) = prefix
                .iter()
                .find(|(c, _, _)| self.at(start + 1).to_ascii_lowercase() == *c)
        {
            let end = self.digits(start + 2, radix, true);
            if end == start + 2 {
                let mut end = start + 2;
                if self.at(end) == b'_' {
                    end += 1;
                }
                if !ident_cont(self.at(end)) {
                    return Found::new(invalid, start, end);
                }
                return Found::new(Problem::TrailingJunk, start, self.ident_end(end));
            }
            // Anything that continues an identifier makes the longer junk token.
            if ident_cont(self.at(end)) && end < self.q.len() {
                return Found::new(Problem::TrailingJunk, start, self.ident_end(end));
            }
            self.pos = end;
            return None;
        }
        let mut end = self.digits(start, 10, false);
        // A fraction: `1.`, `1.5` or `.5`, but not the `..` of a range.
        if self.at(end) == b'.' && self.at(end + 1) != b'.' {
            end = self.digits(end + 1, 10, false);
        }
        if matches!(self.at(end), b'e' | b'E') {
            let mut digits = end + 1;
            if matches!(self.at(digits), b'+' | b'-') {
                digits += 1;
            }
            if self.at(digits).is_ascii_digit() {
                end = self.digits(digits, 10, false);
            } else if digits > end + 1 {
                return Found::new(Problem::TrailingJunk, start, digits);
            }
        }
        self.after_number(start, end)
    }

    fn after_number(&mut self, start: usize, end: usize) -> Option<Found> {
        if ident_start(self.at(end)) && end < self.q.len() {
            return Found::new(Problem::TrailingJunk, start, self.ident_end(end));
        }
        self.pos = end;
        None
    }
}

/// The first problem of a query text. `standard_strings`: backslashes are literal in plain
/// strings (`standard_conforming_strings`).
pub(crate) fn check(query: &[u8], standard_strings: bool) -> Option<Found> {
    let mut s = Scanner { q: query, pos: 0 };
    let mut depth = 0usize;
    // A string literal just ended: another one needs a new line in between.
    let mut after_string = false;
    // A rule's actions are a parenthesised list of statements.
    let mut rule = false;
    let mut words = 0usize;
    while s.pos < s.q.len() {
        let start = s.pos;
        let b = s.at(start);
        let next = s.at(start + 1);
        match b {
            b' ' | b'\t' | b'\x0c' | b'\x0b' => s.pos += 1,
            b'\n' | b'\r' => {
                after_string = false;
                s.pos += 1;
            }
            b'-' if next == b'-' => {
                while s.pos < s.q.len() && !matches!(s.at(s.pos), b'\n' | b'\r') {
                    s.pos += 1;
                }
            }
            b'/' if next == b'*' => {
                let mut level = 0usize;
                loop {
                    if s.pos >= s.q.len() {
                        return Found::new(Problem::UnterminatedComment, start, s.q.len());
                    }
                    if s.at(s.pos) == b'/' && s.at(s.pos + 1) == b'*' {
                        level += 1;
                        s.pos += 2;
                    } else if s.at(s.pos) == b'*' && s.at(s.pos + 1) == b'/' {
                        level = level.saturating_sub(1);
                        s.pos += 2;
                        if level == 0 {
                            break;
                        }
                    } else {
                        s.pos += 1;
                    }
                }
            }
            b'\'' => {
                let Some(end) = s.quoted_end(start, b'\'', !standard_strings) else {
                    return Found::new(Problem::UnterminatedString, start, s.q.len());
                };
                if after_string {
                    return Found::new(Problem::Syntax, start, end);
                }
                after_string = true;
                s.pos = end;
                continue;
            }
            b'"' => {
                let Some(end) = s.quoted_end(start, b'"', false) else {
                    return Found::new(Problem::UnterminatedIdentifier, start, s.q.len());
                };
                if end == start + 2 {
                    return Found::new(Problem::ZeroLengthIdentifier, start, end);
                }
                s.pos = end;
                after_string = false;
            }
            b'$' if next.is_ascii_digit() => {
                let end = s.digits(start + 1, 10, false);
                if ident_start(s.at(end)) && end < s.q.len() {
                    return Found::new(Problem::TrailingJunkParameter, start, s.ident_end(end));
                }
                s.pos = end;
                after_string = false;
            }
            b'$' => {
                let mut i = start + 1;
                if ident_start(s.at(i)) {
                    while i < s.q.len() && ident_cont(s.at(i)) && s.at(i) != b'$' {
                        i += 1;
                    }
                }
                if s.at(i) != b'$' || i >= s.q.len() {
                    s.pos += 1;
                    continue;
                }
                let tag = s.q.get(start..=i).unwrap_or_default();
                let body = s.q.get(i + 1..).unwrap_or_default();
                let Some(at) = body.windows(tag.len()).position(|w| w == tag) else {
                    return Found::new(Problem::UnterminatedDollar, start, s.q.len());
                };
                s.pos = i + 1 + at + tag.len();
                after_string = false;
            }
            _ if b.is_ascii_digit() || (b == b'.' && next.is_ascii_digit()) => {
                if let Some(found) = s.number() {
                    return Some(found);
                }
                after_string = false;
            }
            b'.' if next == b'.' => return Found::new(Problem::Syntax, start, start + 2),
            _ if ident_start(b) => {
                after_string = false;
                let lower = b.to_ascii_lowercase();
                // Prefixed strings: E'…', B'…', X'…', N'…', U&'…' and U&"…".
                if next == b'\'' && matches!(lower, b'e' | b'b' | b'x') {
                    let escapes = lower == b'e';
                    let Some(end) = s.quoted_end(start + 1, b'\'', escapes) else {
                        let problem = match lower {
                            b'x' => Problem::UnterminatedHex,
                            b'b' => Problem::UnterminatedBit,
                            _ => Problem::UnterminatedString,
                        };
                        return Found::new(problem, start, s.q.len());
                    };
                    s.pos = end;
                    after_string = true;
                    continue;
                }
                if lower == b'u' && next == b'&' && matches!(s.at(start + 2), b'\'' | b'"') {
                    let quote = s.at(start + 2);
                    let Some(end) = s.quoted_end(start + 2, quote, false) else {
                        let problem = if quote == b'\'' {
                            Problem::UnterminatedString
                        } else {
                            Problem::UnterminatedIdentifier
                        };
                        return Found::new(problem, start, s.q.len());
                    };
                    s.pos = end;
                    after_string = quote == b'\'';
                    continue;
                }
                s.pos = s.ident_end(start + 1);
                if lower == b'n' && s.pos == start + 1 && next == b'\'' {
                    continue;
                }
                let word = s.q.get(start..s.pos).unwrap_or_default();
                words = words.saturating_add(1);
                if words <= 4 && word.eq_ignore_ascii_case(b"rule") {
                    rule = true;
                }
            }
            _ => {
                after_string = false;
                match b {
                    b'(' => depth = depth.saturating_add(1),
                    b')' => {
                        let Some(d) = depth.checked_sub(1) else {
                            return Found::new(Problem::Syntax, start, start + 1);
                        };
                        depth = d;
                    }
                    b';' => {
                        if depth > 0 && !rule {
                            return Found::new(Problem::Syntax, start, start + 1);
                        }
                        if depth == 0 {
                            rule = false;
                            words = 0;
                        }
                    }
                    _ => {}
                }
                s.pos += 1;
            }
        }
    }
    if depth > 0 {
        return Found::new(Problem::EndOfInput, query.len(), query.len());
    }
    None
}

/// The statement stops where more must follow (`SELECT 1 +`, `DELETE FROM`). Only for
/// statements nothing answers: the engine knows no grammar beyond these endings.
pub(crate) fn stops_short(toks: &[Token]) -> bool {
    let toks = match toks.split_last() {
        Some((last, head)) if last.is_punct(";") => head,
        _ => toks,
    };
    let Some(last) = toks.last() else {
        return false;
    };
    let prev = toks.iter().rev().nth(1);
    let prev_word = |words: &[&str]| prev.is_some_and(|p| words.iter().any(|w| p.is_word(w)));
    let prev_punct = |marks: &[&str]| prev.is_some_and(|p| marks.iter().any(|m| p.is_punct(m)));
    let has = |w: &str| toks.iter().any(|t| t.is_word(w));
    // `WITH … AS (…)` with no statement behind the list.
    if toks.first().is_some_and(|t| t.is_word("with")) && last.is_punct(")") {
        let mut depth = 0usize;
        return !toks.iter().any(|t| {
            if t.is_punct("(") {
                depth = depth.saturating_add(1);
            } else if t.is_punct(")") {
                depth = depth.saturating_sub(1);
            }
            depth == 0
                && [
                    "select", "insert", "update", "delete", "merge", "values", "table",
                ]
                .iter()
                .any(|w| t.is_word(w))
        });
    }
    // A `CASE` without its `END`.
    let count = |w: &str| toks.iter().filter(|t| t.is_word(w)).count();
    if count("case") > count("end") {
        return true;
    }
    match last.kind {
        TokenKind::Punct | TokenKind::Operator => match last.value.as_str() {
            ")" | "]" | ";" => false,
            "*" => {
                !(prev_word(&["select", "distinct", "all", "returning"])
                    || prev_punct(&[".", ",", "("]))
            }
            _ => true,
        },
        TokenKind::Word => {
            // After `AS` or a dot, a keyword is a name.
            let named = prev_word(&["as"]) || prev_punct(&["."]);
            let after = match last.value.as_str() {
                "from" | "where" | "having" | "into" | "join" | "on" | "union" | "limit"
                | "offset" | "by" | "values" | "as" | "order" | "group" => true,
                "set" => true,
                "show" => toks.len() == 1,
                "and" | "or" => has("where") || has("having") || has("on"),
                "not" => prev_word(&["select", "where", "and", "or"]) || prev_punct(&["("]),
                "all" => prev_word(&["union"]),
                "program" => prev_word(&["from", "to"]),
                "table" => prev_word(&["drop", "create", "alter", "truncate"]),
                "role" | "user" => prev_word(&["create", "alter", "drop"]),
                _ => false,
            };
            after && !named
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqltok::{Dialect, tokenize};

    fn first(q: &str) -> Option<(Problem, String, String)> {
        check(q.as_bytes(), true).map(|f| {
            let v = f.vars(q.as_bytes(), 1024);
            (f.problem, v[0].1.clone(), v[1].1.clone())
        })
    }

    #[test]
    fn positions_and_tokens() {
        let want = |p, t: &str, at: &str| Some((p, t.to_owned(), at.to_owned()));
        assert_eq!(
            first("SELECT 'abc"),
            want(Problem::UnterminatedString, "'abc", "8")
        );
        assert_eq!(
            first("SELECT 'é' || 'abc"),
            want(Problem::UnterminatedString, "'abc", "15")
        );
        assert_eq!(
            first("SELECT 64MB"),
            want(Problem::TrailingJunk, "64MB", "8")
        );
        assert_eq!(first("SELECT 100$1"), None);
        assert_eq!(
            first("SELECT 0b12"),
            want(Problem::TrailingJunk, "0b12", "8")
        );
        assert_eq!(first("SELECT (1"), want(Problem::EndOfInput, "", "10"));
        assert_eq!(first("SELECT 1)"), want(Problem::Syntax, ")", "9"));
        assert_eq!(first("SELECT (1;"), want(Problem::Syntax, ";", "10"));
    }

    #[test]
    fn valid_statements_pass() {
        for q in [
            "SELECT 1",
            "SELECT 1.5e-3, 0x1F, 0o17, 0b01, 1_000, .5, 1.",
            "SELECT 'a'\n'b', E'a\\'b', B'01', X'1F', U&'x', N'y', \"A b\", $$ ' $$, $f$ ( $f$",
            "SELECT /* ( /* */ ' */ 1 -- )\n",
            "CREATE RULE r AS ON INSERT TO t DO (SELECT 1; SELECT 2)",
            "SELECT $1, $2::int[] FROM t WHERE a <> 'it''s';;",
        ] {
            assert_eq!(first(q), None, "{q}");
        }
        assert!(check(br"SELECT 'a\'", true).is_none());
        assert!(check(br"SELECT 'a\'", false).is_some());
    }

    #[test]
    fn endings() {
        let short = |q: &str| stops_short(&tokenize(q.as_bytes(), &Dialect::POSTGRES, 100).tokens);
        for q in [
            "SELECT * FROM",
            "SELECT 1 +",
            "SELECT id,",
            "DELETE FROM",
            "DROP TABLE",
            "SELECT 1 ORDER",
            "SELECT 1::",
            "SELECT CASE WHEN 1 THEN 2",
            "SHOW",
            "SET",
            "COPY t FROM PROGRAM",
            "WITH x AS (SELECT 1)",
        ] {
            assert!(short(q), "{q}");
        }
        for q in [
            "SELECT *",
            "SELECT t.* FROM t",
            "SELECT 1 AND",
            "SELECT 1 LIKE",
            "SELECT 1 AS from",
            "ALTER ROLE postgres WITH",
            "BEGIN",
            "SELECT CASE WHEN 1 THEN 2 END",
            "WITH x AS (SELECT 1) SELECT * FROM (x)",
        ] {
            assert!(!short(q), "{q}");
        }
    }
}
