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
//! [`check`] does not judge field names: each list publishes its own at
//! `GET /api/v1/fields/{operation_id}` ([`check_fields`] compares a filter with that catalog,
//! and the API judges every filter whatever the client thinks).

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

/// The comparator written between a field and its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparator {
    /// `field:value`.
    Eq,
    /// `field:>value`.
    Gt,
    /// `field:>=value`.
    Ge,
    /// `field:<value`.
    Lt,
    /// `field:<=value`.
    Le,
}

/// A `field:value` term.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldTerm {
    /// Field name.
    pub field: String,
    /// Comparator.
    pub comparator: Comparator,
    /// The value with its quotes and escapes removed.
    pub value: String,
}

/// What a checked expression holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterSummary {
    /// Terms.
    pub terms: usize,
    /// Field names used, in order of appearance (duplicates kept).
    pub fields: Vec<String>,
    /// The `field:value` terms, in order of appearance.
    pub field_terms: Vec<FieldTerm>,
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
    /// A term, with its field and value when it names a field.
    Term {
        field: Option<FieldTerm>,
    },
}

fn is_field_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

fn ends_word(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'(' | b')' | b'"')
}

/// The text of a quoted value `"…"` starting at `start` and ending before `end`, unescaped.
/// The value was accepted by [`quoted`] already.
fn unquote(s: &[u8], start: usize, end: usize) -> String {
    let inner = s
        .get(start.saturating_add(1)..end.saturating_sub(1))
        .unwrap_or_default();
    let mut out = Vec::with_capacity(inner.len());
    let mut escaped = false;
    for b in inner {
        if !escaped && *b == b'\\' {
            escaped = true;
            continue;
        }
        escaped = false;
        out.push(*b);
    }
    String::from_utf8_lossy(&out).into_owned()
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
                        let mut comparator = Comparator::Eq;
                        for (op, c) in [
                            (&b">="[..], Comparator::Ge),
                            (b"<=", Comparator::Le),
                            (b">", Comparator::Gt),
                            (b"<", Comparator::Lt),
                        ] {
                            if let Some(r) = rest.strip_prefix(op) {
                                rest = r;
                                comparator = c;
                                break;
                            }
                        }
                        let value = if rest.is_empty() {
                            if s.get(j) == Some(&b'"') {
                                let (next, len, stars) = quoted(s, j)?;
                                check_value(j, len, stars)?;
                                let value = unquote(s, j, next);
                                j = next;
                                value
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
                            String::from_utf8_lossy(rest).into_owned()
                        };
                        out.push((
                            at,
                            Tok::Term {
                                field: Some(FieldTerm {
                                    field,
                                    comparator,
                                    value,
                                }),
                            },
                        ));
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
                self.summary.fields.push(f.field.clone());
                self.summary.field_terms.push(f.clone());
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

/// A field of a list's published catalog (`getListFields`).
#[derive(Debug, Clone, serde::Deserialize)]
pub struct CatalogField {
    /// Name used in `q` and `sort`.
    pub name: String,
    /// `keyword`, `text`, `ip`, `number`, `date`, `boolean` (or a type added later).
    #[serde(rename = "type", default)]
    pub ty: String,
    /// The closed set of values, for enumerations.
    #[serde(default)]
    pub values: Option<Vec<String>>,
}

/// Most problems reported at once.
const MAX_PROBLEMS: usize = 10;
/// Most field names listed in a message.
const MAX_LISTED: usize = 40;

/// Compares a checked filter with the catalog of its list, applying the rules the API applies:
/// the field must exist, comparators are for numbers and dates, and an enumeration or boolean
/// takes one of its values (`*` and wildcards aside). Types this client does not know are not
/// judged. Returns the problems, empty when there are none.
pub fn check_fields(summary: &FilterSummary, catalog: &[CatalogField]) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    for t in &summary.field_terms {
        if problems.len() >= MAX_PROBLEMS {
            break;
        }
        let name = sanitize_clip(&t.field, 64);
        let Some(field) = catalog.iter().find(|f| f.name == t.field) else {
            let mut names: Vec<String> = catalog
                .iter()
                .take(MAX_LISTED)
                .map(|f| sanitize_clip(&f.name, 64))
                .collect();
            if catalog.len() > MAX_LISTED {
                names.push("…".to_owned());
            }
            let problem = format!(
                "unknown field `{name}` (this list filters on: {})",
                names.join(", ")
            );
            if !problems.contains(&problem) {
                problems.push(problem);
            }
            continue;
        };
        if t.comparator != Comparator::Eq
            && matches!(field.ty.as_str(), "keyword" | "text" | "ip" | "boolean")
        {
            problems.push(format!(
                "`{name}`: comparators apply to numbers and dates only"
            ));
            continue;
        }
        if t.value == "*" && t.comparator == Comparator::Eq {
            continue;
        }
        match field.ty.as_str() {
            "keyword" if !t.value.contains('*') => {
                if let Some(allowed) = &field.values
                    && !allowed.iter().any(|v| v.eq_ignore_ascii_case(&t.value))
                {
                    let list: Vec<String> = allowed
                        .iter()
                        .take(12)
                        .map(|v| sanitize_clip(v, 40))
                        .collect();
                    problems.push(format!("`{name}` expects one of {}", list.join(", ")));
                }
            }
            "boolean" if t.value != "true" && t.value != "false" => {
                problems.push(format!("`{name}` expects true or false"));
            }
            _ => {}
        }
    }
    problems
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

#[cfg(test)]
mod catalog_tests {
    use super::*;

    fn catalog() -> Vec<CatalogField> {
        let field = |name: &str, ty: &str, values: Option<&[&str]>| CatalogField {
            name: name.to_owned(),
            ty: ty.to_owned(),
            values: values.map(|v| v.iter().map(|s| (*s).to_owned()).collect()),
        };
        vec![
            field("source.ip", "ip", None),
            field("severity", "keyword", Some(&["low", "high"])),
            field("bytes", "number", None),
            field("interactive", "boolean", None),
            field("event.action", "keyword", None),
            field("note", "text", None),
            field("shape", "polygon", None),
        ]
    }

    fn problems(q: &str) -> Vec<String> {
        match check(q) {
            Ok(s) => check_fields(&s, &catalog()),
            Err(e) => panic!("{q}: {e}"),
        }
    }

    #[test]
    fn accepts_what_the_catalog_allows() {
        for q in [
            "",
            "source.ip:198.51.100.0/24",
            "severity:HIGH",
            "severity:hi*",
            "severity:*",
            "bytes:>=10 AND bytes:<20",
            "interactive:true",
            "NOT event.action:login OR note:\"free text\"",
            // A type added later is not judged.
            "shape:>3",
            "free words",
        ] {
            assert_eq!(problems(q), Vec::<String>::new(), "{q}");
        }
    }

    #[test]
    fn names_what_it_does_not() {
        for (q, words) in [
            ("nosuch:1", "unknown field `nosuch`"),
            (
                "severity:>low",
                "comparators apply to numbers and dates only",
            ),
            ("severity:medium", "expects one of low, high"),
            ("interactive:True", "expects true or false"),
            ("source.ip:<10.0.0.1", "comparators apply"),
            ("bytes:1 AND (note:x OR other:y)", "unknown field `other`"),
        ] {
            let p = problems(q);
            assert!(p.iter().any(|m| m.contains(words)), "{q}: {p:?}");
        }
    }

    #[test]
    fn the_report_is_bounded() {
        let q = (0..50)
            .map(|i| format!("f{i}:1"))
            .collect::<Vec<_>>()
            .join(" ");
        let p = problems(&q);
        assert_eq!(p.len(), MAX_PROBLEMS);
        let wide: Vec<CatalogField> = (0..500)
            .map(|i| CatalogField {
                name: format!("field{i}"),
                ty: "keyword".to_owned(),
                values: None,
            })
            .collect();
        let summary = check("zz:1").map_err(|e| e.to_string());
        let p = summary.map(|s| check_fields(&s, &wide)).unwrap_or_default();
        assert!(p.iter().all(|m| m.len() < 4096), "{p:?}");
    }
}
