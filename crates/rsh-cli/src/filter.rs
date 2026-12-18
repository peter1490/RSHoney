//! The API's filter language (`q` on every list), checked before a request is sent.
//!
//! The grammar and limits are those of the contract's description (`info.description` of
//! `openapi.json`):
//!
//! ```text
//! query   := or
//! or      := and ( "OR" and )*
//! and     := unary ( [ "AND" ] unary )*   -- juxtaposition is AND
//! unary   := "NOT" unary | "-" term | "(" or ")" | term
//! term    := field ":" [ ">=" | "<=" | ">" | "<" ] value | value
//! value   := bare-word | '"' characters with \" and \\ escapes '"'
//! ```
//!
//! Limits: 4096 bytes, nesting depth 32, 128 terms, 512 bytes per value, 8 wildcards per value.
//! Field names are not checked here: each list publishes its own at
//! `GET /api/v1/fields/{operation_id}`, and the API answers `invalid_filter` for an unknown one.

use crate::output::sanitize::sanitize_clip;

/// Longest expression, in bytes.
pub const MAX_BYTES: usize = 4096;
/// Deepest nesting of parentheses and `NOT`.
pub const MAX_DEPTH: usize = 32;
/// Most terms.
pub const MAX_TERMS: usize = 128;
/// Longest value, in bytes.
pub const MAX_VALUE_BYTES: usize = 512;
/// Most `*` in one value.
pub const MAX_WILDCARDS: usize = 8;

/// Why an expression does not follow the grammar. `at` is a byte offset.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FilterError {
    /// Longer than [`MAX_BYTES`].
    #[error("the filter is longer than {MAX_BYTES} bytes")]
    TooLong,
    /// Nested deeper than [`MAX_DEPTH`].
    #[error("the filter nests deeper than {MAX_DEPTH} levels (at byte {at})")]
    TooDeep {
        /// Offset.
        at: usize,
    },
    /// More than [`MAX_TERMS`] terms.
    #[error("the filter has more than {MAX_TERMS} terms")]
    TooManyTerms,
    /// A value longer than [`MAX_VALUE_BYTES`] or with more than [`MAX_WILDCARDS`] wildcards.
    #[error(
        "a value at byte {at} is longer than {MAX_VALUE_BYTES} bytes or has more than {MAX_WILDCARDS} wildcards"
    )]
    BadValue {
        /// Offset.
        at: usize,
    },
    /// A quoted value is not closed, or uses an escape other than `\"` and `\\`.
    #[error("bad quoted value at byte {at}: {why}")]
    BadQuote {
        /// Offset.
        at: usize,
        /// What is wrong.
        why: &'static str,
    },
    /// Something else was expected.
    #[error("{expected} expected at byte {at}, found {found}")]
    Unexpected {
        /// Offset.
        at: usize,
        /// What the grammar expects.
        expected: &'static str,
        /// What was found (sanitised).
        found: String,
    },
}

/// What a checked expression holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterSummary {
    /// Terms.
    pub terms: usize,
    /// Field names used, in order of appearance (duplicates kept).
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    LParen,
    RParen,
    Or,
    And,
    Not,
    /// `-` directly before a term.
    Minus,
    /// A term: optional field, the value's offset.
    Term {
        field: Option<String>,
    },
}

fn is_field_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

fn ends_word(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'(' | b')' | b'"')
}

/// Reads a quoted value starting at `i` (the opening quote); returns the offset after it.
fn quoted(s: &[u8], i: usize) -> Result<(usize, usize, usize), FilterError> {
    let start = i;
    let mut j = i.saturating_add(1);
    let mut len = 0usize;
    let mut stars = 0usize;
    loop {
        match s.get(j) {
            None => {
                return Err(FilterError::BadQuote {
                    at: start,
                    why: "no closing quote",
                });
            }
            Some(b'"') => return Ok((j.saturating_add(1), len, stars)),
            Some(b'\\') => match s.get(j.saturating_add(1)) {
                Some(b'"' | b'\\') => {
                    len = len.saturating_add(1);
                    j = j.saturating_add(2);
                }
                _ => {
                    return Err(FilterError::BadQuote {
                        at: j,
                        why: "only \\\" and \\\\ are escapes",
                    });
                }
            },
            Some(b) => {
                if *b == b'*' {
                    stars = stars.saturating_add(1);
                }
                len = len.saturating_add(1);
                j = j.saturating_add(1);
            }
        }
    }
}

fn check_value(at: usize, len: usize, stars: usize) -> Result<(), FilterError> {
    if len > MAX_VALUE_BYTES || stars > MAX_WILDCARDS {
        return Err(FilterError::BadValue { at });
    }
    Ok(())
}

fn tokens(q: &str) -> Result<Vec<(usize, Tok)>, FilterError> {
    let s = q.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(&b) = s.get(i) {
        if b.is_ascii_whitespace() {
            i = i.saturating_add(1);
            continue;
        }
        let at = i;
        match b {
            b'(' => {
                out.push((at, Tok::LParen));
                i = i.saturating_add(1);
                continue;
            }
            b')' => {
                out.push((at, Tok::RParen));
                i = i.saturating_add(1);
                continue;
            }
            b'"' => {
                let (next, len, stars) = quoted(s, i)?;
                check_value(at, len, stars)?;
                out.push((at, Tok::Term { field: None }));
                i = next;
                continue;
            }
            b'-' if s
                .get(i.saturating_add(1))
                .is_some_and(|n| !ends_word(*n) || *n == b'"') =>
            {
                out.push((at, Tok::Minus));
                i = i.saturating_add(1);
                continue;
            }
            _ => {}
        }
        let mut j = i;
        while s.get(j).is_some_and(|c| !ends_word(*c)) {
            j = j.saturating_add(1);
        }
        let word = s.get(i..j).unwrap_or_default();
        match word {
            b"OR" => out.push((at, Tok::Or)),
            b"AND" => out.push((at, Tok::And)),
            b"NOT" => out.push((at, Tok::Not)),
            _ => {
                let colon = word.iter().position(|c| *c == b':');
                match colon {
                    Some(k)
                        if k > 0
                            && word
                                .get(..k)
                                .is_some_and(|f| f.iter().all(|c| is_field_byte(*c))) =>
                    {
                        let field =
                            String::from_utf8_lossy(word.get(..k).unwrap_or_default()).into_owned();
                        let mut rest = word.get(k.saturating_add(1)..).unwrap_or_default();
                        for op in [&b">="[..], b"<=", b">", b"<"] {
                            if let Some(r) = rest.strip_prefix(op) {
                                rest = r;
                                break;
                            }
                        }
                        if rest.is_empty() {
                            if s.get(j) == Some(&b'"') {
                                let (next, len, stars) = quoted(s, j)?;
                                check_value(j, len, stars)?;
                                j = next;
                            } else {
                                return Err(FilterError::Unexpected {
                                    at: j,
                                    expected: "a value after the field",
                                    found: describe(s, j),
                                });
                            }
                        } else {
                            let stars = rest.iter().filter(|c| **c == b'*').count();
                            check_value(at, rest.len(), stars)?;
                        }
                        out.push((at, Tok::Term { field: Some(field) }));
                    }
                    _ => {
                        let stars = word.iter().filter(|c| **c == b'*').count();
                        check_value(at, word.len(), stars)?;
                        out.push((at, Tok::Term { field: None }));
                    }
                }
            }
        }
        i = j;
    }
    Ok(out)
}

fn describe(s: &[u8], at: usize) -> String {
    match s.get(at..) {
        None | Some([]) => "the end".to_owned(),
        Some(rest) => {
            let end = rest.len().min(20);
            format!(
                "`{}`",
                sanitize_clip(
                    &String::from_utf8_lossy(rest.get(..end).unwrap_or_default()),
                    20
                )
            )
        }
    }
}

struct Parser<'a> {
    src: &'a [u8],
    toks: Vec<(usize, Tok)>,
    pos: usize,
    summary: FilterSummary,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|(_, t)| t)
    }

    fn at(&self) -> usize {
        self.toks
            .get(self.pos)
            .map_or(self.src.len(), |(at, _)| *at)
    }

    fn unexpected(&self, expected: &'static str) -> FilterError {
        FilterError::Unexpected {
            at: self.at(),
            expected,
            found: describe(self.src, self.at()),
        }
    }

    fn or(&mut self, depth: usize) -> Result<(), FilterError> {
        self.and(depth)?;
        while self.peek() == Some(&Tok::Or) {
            self.pos = self.pos.saturating_add(1);
            self.and(depth)?;
        }
        Ok(())
    }

    fn and(&mut self, depth: usize) -> Result<(), FilterError> {
        self.unary(depth)?;
        loop {
            match self.peek() {
                None | Some(Tok::Or | Tok::RParen) => return Ok(()),
                Some(Tok::And) => {
                    self.pos = self.pos.saturating_add(1);
                    self.unary(depth)?;
                }
                Some(_) => self.unary(depth)?,
            }
        }
    }

    fn unary(&mut self, depth: usize) -> Result<(), FilterError> {
        if depth >= MAX_DEPTH {
            return Err(FilterError::TooDeep { at: self.at() });
        }
        match self.peek().cloned() {
            Some(Tok::Not) => {
                self.pos = self.pos.saturating_add(1);
                self.unary(depth.saturating_add(1))
            }
            Some(Tok::Minus) => {
                self.pos = self.pos.saturating_add(1);
                match self.peek() {
                    Some(Tok::Term { .. }) => self.term(),
                    _ => Err(self.unexpected("a term after `-`")),
                }
            }
            Some(Tok::LParen) => {
                self.pos = self.pos.saturating_add(1);
                self.or(depth.saturating_add(1))?;
                if self.peek() != Some(&Tok::RParen) {
                    return Err(self.unexpected("`)`"));
                }
                self.pos = self.pos.saturating_add(1);
                Ok(())
            }
            Some(Tok::Term { .. }) => self.term(),
            _ => Err(self.unexpected("a term, `NOT`, `-` or `(`")),
        }
    }

    fn term(&mut self) -> Result<(), FilterError> {
        if let Some((_, Tok::Term { field })) = self.toks.get(self.pos) {
            if let Some(f) = field {
                self.summary.fields.push(f.clone());
            }
            self.summary.terms = self.summary.terms.saturating_add(1);
            if self.summary.terms > MAX_TERMS {
                return Err(FilterError::TooManyTerms);
            }
            self.pos = self.pos.saturating_add(1);
            Ok(())
        } else {
            Err(self.unexpected("a term"))
        }
    }
}

/// Checks `q` against the grammar and limits. An empty expression is accepted (no filter).
pub fn check(q: &str) -> Result<FilterSummary, FilterError> {
    if q.len() > MAX_BYTES {
        return Err(FilterError::TooLong);
    }
    let toks = tokens(q)?;
    let mut p = Parser {
        src: q.as_bytes(),
        toks,
        pos: 0,
        summary: FilterSummary::default(),
    };
    if p.toks.is_empty() {
        return Ok(p.summary);
    }
    p.or(0)?;
    if p.pos < p.toks.len() {
        return Err(p.unexpected("`OR`, `AND` or the end"));
    }
    Ok(p.summary)
}

/// Quotes a value for the filter language (`"` and `\` escaped).
pub fn quote(v: &str) -> String {
    let mut s = String::with_capacity(v.len().saturating_add(2));
    s.push('"');
    for c in v.chars() {
        if c == '"' || c == '\\' {
            s.push('\\');
        }
        s.push(c);
    }
    s.push('"');
    s
}
