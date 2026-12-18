//! The filter grammar shared by every list endpoint (`q=`), parsed into a typed tree.
//!
//! The syntax is the console's query bar (console/src/lib/query):
//!
//! ```text
//! query   := or
//! or      := and ( "OR" and )*
//! and     := unary ( [ "AND" ] unary )*            -- juxtaposition is AND
//! unary   := "NOT" unary | "-" term | "(" or ")" | term
//! term    := field ":" [ ">=" | "<=" | ">" | "<" ] value  |  value
//! value   := bare-word | '"' characters, with \" and \\ escapes '"'
//! ```
//!
//! * `field:value` matches by the field's [`FieldType`]: keyword equality (case-insensitive),
//!   text substring, IP exact or CIDR, number and date comparisons, booleans.
//! * `*` inside a keyword, text or IP value is a wildcard; `field:*` means "has a value".
//! * A bare word (no field) searches the catalog's free-text fields.
//! * `AND`, `OR`, `NOT` are upper case; anything else is a word.
//!
//! The tree is typed and validated against the catalog: unknown fields, values of the wrong
//! type and comparators a type does not support are errors, reported with character offsets.
//! Hard caps bound the work: [`FilterLimits`]. Stores translate the tree into their own query
//! language with bound parameters; it is never spliced into query text.

use std::net::IpAddr;

/// The grammar, as published in the API description.
pub const GRAMMAR: &str = "Every list endpoint accepts the same filter language in `q` \
(the console's query bar):\n\n\
```\nquery   := or\nor      := and ( \"OR\" and )*\nand     := unary ( [ \"AND\" ] unary )*   -- juxtaposition is AND\n\
unary   := \"NOT\" unary | \"-\" term | \"(\" or \")\" | term\nterm    := field \":\" [ \">=\" | \"<=\" | \">\" | \"<\" ] value | value\n\
value   := bare-word | '\"' characters with \\\" and \\\\ escapes '\"'\n```\n\n\
* `field:value` matches by type: keyword equality (case-insensitive), text substring, IP exact or \
CIDR (`source.ip:10.0.0.0/8`), number and date comparisons (`started_at:>=2026-01-01`), booleans.\n\
* `*` is a wildcard in keyword, text and IP values; `field:*` means the field has a value.\n\
* A bare word searches the endpoint's free-text fields.\n\
* Limits: 4096 bytes, nesting depth 32, 128 terms, 512 bytes per value, 8 wildcards per value.\n\
* The fields of each list are published at `GET /api/v1/fields/{operation_id}`.\n\n\
Sorting: `sort=field,-other` (at most 3 keys; ties broken by identifier). Paging: `limit` \
(1-500) and the opaque `cursor` from `next_cursor`, bound to the query that issued it. Time \
range: `from`, `to` (RFC 3339) on the list's time field. Export: `format=csv` or `format=jsonl` \
streams every matching row (CSV cells starting with = + - @ are prefixed with ').";

use crate::error::{ApiError, ErrorCode, FieldProblem, Location};
use crate::list::fields::{FieldSet, FieldType};
use rsh_core::Timestamp;

/// Caps on a filter expression.
#[derive(Clone, Copy, Debug)]
pub struct FilterLimits {
    /// Longest expression, bytes.
    pub max_bytes: usize,
    /// Deepest nesting of parentheses and `NOT`.
    pub max_depth: usize,
    /// Most terms.
    pub max_terms: usize,
    /// Longest value, bytes.
    pub max_value_bytes: usize,
    /// Most `*` in one value.
    pub max_wildcards: usize,
}

impl Default for FilterLimits {
    fn default() -> Self {
        Self {
            max_bytes: 4096,
            max_depth: 32,
            max_terms: 128,
            max_value_bytes: 512,
            max_wildcards: 8,
        }
    }
}

/// Comparator of a term.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cmp {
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

impl Cmp {
    /// Applies the comparator to an ordering of `actual` against the term's value.
    pub fn holds(self, ord: std::cmp::Ordering) -> bool {
        use std::cmp::Ordering::*;
        match self {
            Cmp::Eq => ord == Equal,
            Cmp::Gt => ord == Greater,
            Cmp::Ge => ord != Less,
            Cmp::Lt => ord == Less,
            Cmp::Le => ord != Greater,
        }
    }
}

/// A wildcard pattern, lower-cased. `anchored` patterns must match the whole value.
#[derive(Clone, Debug, PartialEq)]
pub struct Glob {
    /// Pattern with `*`.
    pub pattern: String,
    /// Whole-value match (keyword, IP) or substring match (text, free text).
    pub anchored: bool,
}

impl Glob {
    /// Case-insensitive match of `text`.
    pub fn matches(&self, text: &str) -> bool {
        let text = text.to_lowercase();
        if self.anchored {
            wildcard_match(self.pattern.as_bytes(), text.as_bytes())
        } else {
            let mut p = String::with_capacity(self.pattern.len() + 2);
            p.push('*');
            p.push_str(&self.pattern);
            p.push('*');
            wildcard_match(p.as_bytes(), text.as_bytes())
        }
    }
}

/// Iterative `*` matching with single-star backtracking: O(pattern × text) worst case.
fn wildcard_match(p: &[u8], t: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] != b'*' && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// What a term tests.
#[derive(Clone, Debug, PartialEq)]
pub enum Predicate {
    /// The field has a non-empty value (`field:*`).
    Exists,
    /// Keyword equality, case-insensitive (value lower-cased).
    Equals(String),
    /// Substring, case-insensitive (value lower-cased).
    Contains(String),
    /// Wildcard match.
    Glob(Glob),
    /// Exact IP address.
    Ip(IpAddr),
    /// IP network.
    Cidr(IpAddr, u8),
    /// Number comparison.
    Number(Cmp, f64),
    /// Date comparison.
    Date(Cmp, Timestamp),
    /// Boolean equality.
    Bool(bool),
}

/// One `field:value` test, or a bare word (`field` is `None`).
#[derive(Clone, Debug, PartialEq)]
pub struct Term {
    /// Index of the field in the catalog; `None` for free text.
    pub field: Option<usize>,
    /// The test.
    pub predicate: Predicate,
}

/// A parsed, typed filter.
#[derive(Clone, Debug, PartialEq)]
pub enum Filter {
    /// All children match.
    And(Vec<Filter>),
    /// Any child matches.
    Or(Vec<Filter>),
    /// The child does not match.
    Not(Box<Filter>),
    /// A test.
    Term(Term),
}

impl Filter {
    /// `a AND b`, flattening.
    pub fn and(self, other: Filter) -> Filter {
        match (self, other) {
            (Filter::And(mut a), Filter::And(b)) => {
                a.extend(b);
                Filter::And(a)
            }
            (Filter::And(mut a), b) => {
                a.push(b);
                Filter::And(a)
            }
            (a, b) => Filter::And(vec![a, b]),
        }
    }

    /// Combines optional filters with AND.
    pub fn and_opt(a: Option<Filter>, b: Option<Filter>) -> Option<Filter> {
        match (a, b) {
            (Some(a), Some(b)) => Some(a.and(b)),
            (a, None) => a,
            (None, b) => b,
        }
    }

    /// A term on the field called `name` (programmatic constraints, e.g. ownership).
    pub fn field_equals(set: &FieldSet, name: &str, value: &str) -> Option<Filter> {
        set.get(name).map(|(i, _)| {
            Filter::Term(Term {
                field: Some(i),
                predicate: Predicate::Equals(value.to_lowercase()),
            })
        })
    }
}

/// One problem in a filter expression.
#[derive(Clone, Debug, PartialEq)]
pub struct QueryProblem {
    /// Message.
    pub message: String,
    /// Start, characters.
    pub start: usize,
    /// End, characters.
    pub end: usize,
}

impl QueryProblem {
    fn new(message: impl Into<String>, start: usize, end: usize) -> Self {
        Self {
            message: message.into(),
            start,
            end,
        }
    }
}

/// Converts problems into a 400 `invalid_filter`.
pub fn problems_to_error(problems: Vec<QueryProblem>) -> ApiError {
    let mut e = ApiError::new(ErrorCode::InvalidFilter).detail("the filter expression is invalid");
    for p in problems.into_iter().take(20) {
        let mut fp = FieldProblem::new(Location::Query, "q", p.message);
        fp.start = u32::try_from(p.start).ok();
        fp.end = u32::try_from(p.end).ok();
        e = e.field(fp);
    }
    e
}

/// Converts problems of a filter carried in a request body (`field`) into a 422
/// `validation_failed` naming that field, with positions.
pub fn body_problems_to_error(field: &str, problems: Vec<QueryProblem>) -> ApiError {
    let mut e =
        ApiError::new(ErrorCode::ValidationFailed).detail("the filter expression is invalid");
    for p in problems.into_iter().take(20) {
        let mut fp = FieldProblem::new(Location::Body, field, p.message);
        fp.start = u32::try_from(p.start).ok();
        fp.end = u32::try_from(p.end).ok();
        e = e.field(fp);
    }
    e
}

#[derive(Clone, Debug)]
enum Tok {
    LParen(usize),
    RParen(usize),
    And(usize, usize),
    Or(usize, usize),
    Not(usize, usize),
    Term(RawTerm),
}

#[derive(Clone, Debug)]
struct RawTerm {
    start: usize,
    end: usize,
    negated: bool,
    field: Option<String>,
    field_start: usize,
    value_start: usize,
    cmp: Cmp,
    value: String,
    quoted: bool,
    unterminated: bool,
}

fn tokenize(chars: &[char]) -> Vec<Tok> {
    let mut out = Vec::new();
    let n = chars.len();
    let mut i = 0usize;
    let at = |k: usize| chars.get(k).copied();
    while i < n {
        let Some(c) = at(i) else { break };
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '(' {
            out.push(Tok::LParen(i));
            i += 1;
            continue;
        }
        if c == ')' {
            out.push(Tok::RParen(i));
            i += 1;
            continue;
        }
        let start = i;
        let mut negated = false;
        if c == '-' && at(i + 1).is_some_and(|d| !d.is_whitespace()) {
            negated = true;
            i += 1;
        }
        let field_start = i;
        let mut segment = String::new();
        while let Some(d) = at(i) {
            if d.is_whitespace() || d == '(' || d == ')' || d == '"' || d == ':' {
                break;
            }
            segment.push(d);
            i += 1;
        }
        let mut field = None;
        let mut value_start = field_start;
        if at(i) == Some(':') && !segment.is_empty() {
            field = Some(std::mem::take(&mut segment));
            i += 1;
            value_start = i;
        }
        let mut cmp = Cmp::Eq;
        if field.is_some() {
            match (at(i), at(i + 1)) {
                (Some('>'), Some('=')) => {
                    cmp = Cmp::Ge;
                    i += 2;
                }
                (Some('<'), Some('=')) => {
                    cmp = Cmp::Le;
                    i += 2;
                }
                (Some('>'), _) => {
                    cmp = Cmp::Gt;
                    i += 1;
                }
                (Some('<'), _) => {
                    cmp = Cmp::Lt;
                    i += 1;
                }
                _ => {}
            }
        }
        let mut value = segment;
        let mut quoted = false;
        let mut unterminated = false;
        if at(i) == Some('"') && (field.is_some() || value.is_empty()) {
            quoted = true;
            i += 1;
            value = String::new();
            let mut closed = false;
            while let Some(d) = at(i) {
                if d == '\\'
                    && let Some(e) = at(i + 1)
                {
                    value.push(e);
                    i += 2;
                    continue;
                }
                if d == '"' {
                    closed = true;
                    i += 1;
                    break;
                }
                value.push(d);
                i += 1;
            }
            unterminated = !closed;
        } else {
            while let Some(d) = at(i) {
                if d.is_whitespace() || d == '(' || d == ')' {
                    break;
                }
                value.push(d);
                i += 1;
            }
        }
        if field.is_none() && !negated && !quoted {
            match value.as_str() {
                "AND" => {
                    out.push(Tok::And(start, i));
                    continue;
                }
                "OR" => {
                    out.push(Tok::Or(start, i));
                    continue;
                }
                "NOT" => {
                    out.push(Tok::Not(start, i));
                    continue;
                }
                _ => {}
            }
        }
        out.push(Tok::Term(RawTerm {
            start,
            end: i,
            negated,
            field,
            field_start,
            value_start,
            cmp,
            value,
            quoted,
            unterminated,
        }));
    }
    out
}

struct Parser<'a> {
    toks: Vec<Tok>,
    pos: usize,
    set: &'a FieldSet,
    limits: FilterLimits,
    problems: Vec<QueryProblem>,
    terms: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn bail_deep(&mut self, start: usize, end: usize) {
        self.problems.push(QueryProblem::new(
            "the expression is nested too deeply",
            start,
            end,
        ));
        self.pos = self.toks.len();
    }

    fn or(&mut self, depth: usize) -> Option<Filter> {
        let mut children = Vec::new();
        let first = self.and(depth);
        let mut left_missing = first.is_none();
        if let Some(f) = first {
            children.push(f);
        }
        while let Some(Tok::Or(s, e)) = self.peek().cloned() {
            self.pos += 1;
            let right = self.and(depth);
            if left_missing || right.is_none() {
                self.problems
                    .push(QueryProblem::new("OR needs a term on both sides", s, e));
            }
            if let Some(f) = right {
                children.push(f);
            }
            left_missing = false;
        }
        match children.len() {
            0 => None,
            1 => children.pop(),
            _ => Some(Filter::Or(children)),
        }
    }

    fn and(&mut self, depth: usize) -> Option<Filter> {
        let mut children = Vec::new();
        let mut operand = false;
        loop {
            match self.peek() {
                None | Some(Tok::Or(..)) | Some(Tok::RParen(_)) => break,
                Some(Tok::And(s, e)) => {
                    let (s, e) = (*s, *e);
                    self.pos += 1;
                    let next = matches!(
                        self.peek(),
                        Some(Tok::Not(..)) | Some(Tok::LParen(_)) | Some(Tok::Term(_))
                    );
                    if !operand || !next {
                        self.problems.push(QueryProblem::new(
                            "AND needs a term on both sides",
                            s,
                            e,
                        ));
                    }
                }
                Some(_) => {
                    operand = true;
                    if let Some(f) = self.unary(depth) {
                        children.push(f);
                    }
                }
            }
        }
        match children.len() {
            0 => None,
            1 => children.pop(),
            _ => Some(Filter::And(children)),
        }
    }

    fn unary(&mut self, depth: usize) -> Option<Filter> {
        let tok = self.peek().cloned()?;
        if depth > self.limits.max_depth {
            let (s, e) = tok_span(&tok);
            self.bail_deep(s, e);
            return None;
        }
        match tok {
            Tok::Not(s, e) => {
                self.pos += 1;
                match self.unary(depth + 1) {
                    Some(f) => Some(Filter::Not(Box::new(f))),
                    None => {
                        self.problems
                            .push(QueryProblem::new("NOT needs a term after it", s, e));
                        None
                    }
                }
            }
            Tok::LParen(s) => {
                self.pos += 1;
                let inner = self.or(depth + 1);
                if matches!(self.peek(), Some(Tok::RParen(_))) {
                    self.pos += 1;
                } else {
                    self.problems
                        .push(QueryProblem::new("missing closing parenthesis", s, s + 1));
                }
                if inner.is_none() {
                    self.problems
                        .push(QueryProblem::new("empty parentheses", s, s + 1));
                }
                inner
            }
            Tok::Term(t) => {
                self.pos += 1;
                self.term(t)
            }
            other => {
                self.pos += 1;
                let (s, e) = tok_span(&other);
                self.problems
                    .push(QueryProblem::new("unexpected token", s, e));
                None
            }
        }
    }

    fn term(&mut self, t: RawTerm) -> Option<Filter> {
        self.terms += 1;
        if self.terms > self.limits.max_terms {
            if self.terms == self.limits.max_terms + 1 {
                self.problems.push(QueryProblem::new(
                    format!("more than {} terms", self.limits.max_terms),
                    t.start,
                    t.end,
                ));
            }
            return None;
        }
        if t.unterminated {
            self.problems.push(QueryProblem::new(
                "unterminated quoted value",
                t.start,
                t.end,
            ));
            return None;
        }
        if t.value.len() > self.limits.max_value_bytes {
            self.problems.push(QueryProblem::new(
                format!("value longer than {} bytes", self.limits.max_value_bytes),
                t.value_start,
                t.end,
            ));
            return None;
        }
        if t.value.matches('*').count() > self.limits.max_wildcards {
            self.problems.push(QueryProblem::new(
                format!(
                    "more than {} wildcards in one value",
                    self.limits.max_wildcards
                ),
                t.value_start,
                t.end,
            ));
            return None;
        }
        let term = match &t.field {
            None => {
                if t.value.is_empty() {
                    if t.negated && !t.quoted {
                        self.problems.push(QueryProblem::new(
                            "use NOT before a parenthesis",
                            t.start,
                            t.end,
                        ));
                    }
                    return None;
                }
                if self.set.free_text.is_empty() {
                    self.problems.push(QueryProblem::new(
                        "this list has no free-text search; use field:value",
                        t.start,
                        t.end,
                    ));
                    return None;
                }
                Term {
                    field: None,
                    predicate: free_text_predicate(&t.value),
                }
            }
            Some(name) => {
                if t.value.is_empty() && !t.quoted {
                    self.problems.push(QueryProblem::new(
                        format!("no value after `{}:`", crate::error::clip(name, 64)),
                        t.start,
                        t.end,
                    ));
                    return None;
                }
                let Some((idx, def)) = self.set.get(name) else {
                    self.problems.push(QueryProblem::new(
                        format!("unknown field `{}`", crate::error::clip(name, 64)),
                        t.field_start,
                        t.value_start.saturating_sub(1),
                    ));
                    return None;
                };
                match typed_predicate(def.ty, def.values.as_deref(), t.cmp, &t.value) {
                    Ok(p) => Term {
                        field: Some(idx),
                        predicate: p,
                    },
                    Err(msg) => {
                        self.problems.push(QueryProblem::new(
                            format!("`{}`: {msg}", def.name),
                            t.value_start,
                            t.end,
                        ));
                        return None;
                    }
                }
            }
        };
        let f = Filter::Term(term);
        Some(if t.negated {
            Filter::Not(Box::new(f))
        } else {
            f
        })
    }
}

fn tok_span(t: &Tok) -> (usize, usize) {
    match t {
        Tok::LParen(s) | Tok::RParen(s) => (*s, s + 1),
        Tok::And(s, e) | Tok::Or(s, e) | Tok::Not(s, e) => (*s, *e),
        Tok::Term(t) => (t.start, t.end),
    }
}

fn free_text_predicate(value: &str) -> Predicate {
    if value == "*" {
        Predicate::Exists
    } else if value.contains('*') {
        Predicate::Glob(Glob {
            pattern: value.to_lowercase(),
            anchored: false,
        })
    } else {
        Predicate::Contains(value.to_lowercase())
    }
}

/// Parses `YYYY-MM-DD` or RFC 3339.
pub fn parse_date(value: &str) -> Option<Timestamp> {
    if let Ok(t) = Timestamp::parse(value) {
        return Some(t);
    }
    let b = value.as_bytes();
    if b.len() == 10 && b.get(4) == Some(&b'-') && b.get(7) == Some(&b'-') {
        return Timestamp::parse(&format!("{value}T00:00:00Z")).ok();
    }
    None
}

/// Parses `address/prefix`.
pub fn parse_cidr(value: &str) -> Option<(IpAddr, u8)> {
    let (addr, len) = value.split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    (len <= max).then_some((addr, len))
}

fn typed_predicate(
    ty: FieldType,
    values: Option<&[String]>,
    cmp: Cmp,
    value: &str,
) -> Result<Predicate, String> {
    let orderable = matches!(ty, FieldType::Number | FieldType::Date);
    if cmp != Cmp::Eq && !orderable {
        return Err("comparators apply to numbers and dates only".into());
    }
    if value == "*" && cmp == Cmp::Eq {
        return Ok(Predicate::Exists);
    }
    match ty {
        FieldType::Keyword => {
            if value.contains('*') {
                return Ok(Predicate::Glob(Glob {
                    pattern: value.to_lowercase(),
                    anchored: true,
                }));
            }
            if let Some(allowed) = values
                && !allowed.iter().any(|v| v.eq_ignore_ascii_case(value))
            {
                let list: Vec<&str> = allowed.iter().map(String::as_str).take(12).collect();
                return Err(format!("expects one of {}", list.join(", ")));
            }
            Ok(Predicate::Equals(value.to_lowercase()))
        }
        FieldType::Text => Ok(free_text_predicate(value)),
        FieldType::Ip => {
            if let Some((a, l)) = parse_cidr(value) {
                return Ok(Predicate::Cidr(a, l));
            }
            if value.contains('*') {
                return Ok(Predicate::Glob(Glob {
                    pattern: value.to_lowercase(),
                    anchored: true,
                }));
            }
            value
                .parse::<IpAddr>()
                .map(Predicate::Ip)
                .map_err(|_| "expects an IP address, a CIDR or a wildcard".into())
        }
        FieldType::Number => value
            .parse::<f64>()
            .ok()
            .filter(|n| n.is_finite())
            .map(|n| Predicate::Number(cmp, n))
            .ok_or_else(|| "expects a number".into()),
        FieldType::Date => parse_date(value)
            .map(|t| Predicate::Date(cmp, t))
            .ok_or_else(|| "expects a date (RFC 3339 or YYYY-MM-DD)".into()),
        FieldType::Boolean => match value {
            "true" => Ok(Predicate::Bool(true)),
            "false" => Ok(Predicate::Bool(false)),
            _ => Err("expects true or false".into()),
        },
    }
}

/// Parses `input` against `set`. `Ok(None)` for an empty expression.
pub fn parse(
    input: &str,
    set: &FieldSet,
    limits: FilterLimits,
) -> Result<Option<Filter>, Vec<QueryProblem>> {
    if input.len() > limits.max_bytes {
        return Err(vec![QueryProblem::new(
            format!("the expression is longer than {} bytes", limits.max_bytes),
            0,
            input.chars().count(),
        )]);
    }
    let chars: Vec<char> = input.chars().collect();
    let toks = tokenize(&chars);
    let mut p = Parser {
        toks,
        pos: 0,
        set,
        limits,
        problems: Vec::new(),
        terms: 0,
    };
    let mut parts = Vec::new();
    while p.pos < p.toks.len() {
        if let Some(f) = p.or(0) {
            parts.push(f);
        }
        if let Some(Tok::RParen(s)) = p.peek().cloned() {
            p.problems
                .push(QueryProblem::new("unmatched closing parenthesis", s, s + 1));
            p.pos += 1;
        }
    }
    if !p.problems.is_empty() {
        return Err(p.problems);
    }
    Ok(match parts.len() {
        0 => None,
        1 => parts.pop(),
        _ => Some(Filter::And(parts)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set() -> FieldSet {
        FieldSet::builder("/id")
            .keyword("id", "/id", "id")
            .ip("source.ip", "/source/ip", "ip")
            .number("source.port", "/source/port", "port")
            .date("started_at", "/started_at", "start")
            .boolean("interactive", "/interactive", "interactive")
            .enumeration("severity", "/severity", "sev", ["low", "high"])
            .text("path", "/paths/*", "paths")
            .free_text("/paths/*")
            .build()
    }

    fn ok(q: &str) -> Option<Filter> {
        parse(q, &set(), FilterLimits::default()).unwrap_or_else(|e| panic!("{q}: {e:?}"))
    }

    fn err(q: &str) -> Vec<QueryProblem> {
        parse(q, &set(), FilterLimits::default()).expect_err(q)
    }

    #[test]
    fn grammar() {
        assert_eq!(ok(""), None);
        assert!(matches!(
            ok("source.ip:10.0.0.0/8"),
            Some(Filter::Term(Term {
                predicate: Predicate::Cidr(_, 8),
                ..
            }))
        ));
        assert!(matches!(ok("a b"), Some(Filter::And(v)) if v.len() == 2));
        assert!(matches!(ok("a OR b"), Some(Filter::Or(v)) if v.len() == 2));
        assert!(matches!(ok("NOT a"), Some(Filter::Not(_))));
        assert!(matches!(ok("-severity:low"), Some(Filter::Not(_))));
        assert!(matches!(ok("(a OR b) severity:high"), Some(Filter::And(_))));
        assert!(matches!(
            ok("source.port:>=1024"),
            Some(Filter::Term(Term {
                predicate: Predicate::Number(Cmp::Ge, _),
                ..
            }))
        ));
        assert!(matches!(
            ok("started_at:<2026-12-01"),
            Some(Filter::Term(Term {
                predicate: Predicate::Date(Cmp::Lt, _),
                ..
            }))
        ));
        assert!(matches!(
            ok("path:\"/remote/log in\""),
            Some(Filter::Term(Term {
                predicate: Predicate::Contains(_),
                ..
            }))
        ));
        assert!(matches!(
            ok("id:*"),
            Some(Filter::Term(Term {
                predicate: Predicate::Exists,
                ..
            }))
        ));
        assert!(matches!(
            ok("source.ip:10.0.*"),
            Some(Filter::Term(Term {
                predicate: Predicate::Glob(_),
                ..
            }))
        ));
    }

    #[test]
    fn errors_with_offsets() {
        let e = err("nope:1");
        assert_eq!((e[0].start, e[0].end), (0, 4));
        assert!(!err("source.port:abc").is_empty());
        assert!(!err("severity:medium").is_empty());
        assert!(!err("severity:>low").is_empty());
        assert!(!err("(a").is_empty());
        assert!(!err("a)").is_empty());
        assert!(!err("()").is_empty());
        assert!(!err("NOT").is_empty());
        assert!(!err("a OR").is_empty());
        assert!(!err("path:\"open").is_empty());
        assert!(!err("interactive:yes").is_empty());
        assert!(!err("id:").is_empty());
    }

    #[test]
    fn caps() {
        let deep = format!("{}a{}", "(".repeat(40), ")".repeat(40));
        assert!(err(&deep).iter().any(|p| p.message.contains("deeply")));
        let many = "a ".repeat(200);
        assert!(err(&many).iter().any(|p| p.message.contains("terms")));
        assert!(!err(&"x".repeat(5000)).is_empty());
        assert!(!err(&format!("id:{}", "*a".repeat(20))).is_empty());
        let nots = "NOT ".repeat(100) + "a";
        assert!(!err(&nots).is_empty());
    }

    #[test]
    fn glob() {
        let g = Glob {
            pattern: "a*c".into(),
            anchored: true,
        };
        assert!(g.matches("ABC"));
        assert!(g.matches("ac"));
        assert!(!g.matches("abd"));
        let g = Glob {
            pattern: "b*d".into(),
            anchored: false,
        };
        assert!(g.matches("xxbyydzz"));
        let worst = Glob {
            pattern: "*a*a*a*a*a*a*a*b".into(),
            anchored: true,
        };
        assert!(!worst.matches(&"a".repeat(4000)));
    }
}
