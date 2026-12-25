//! Constant expressions: what an `INSERT` value, `SET @x = …` or a `SELECT … INTO` of one
//! computes. A form that is not one of these is left to the recorded expression evaluator, and
//! what neither knows is not computed (the caller then does not handle the statement).

use super::state::MAX_VALUE;
use super::value::{self, Literal};
use super::{CatalogSpec, Cursor, list};
use crate::codec::ColumnDef;
use crate::responder::{Cell, QueryRequest};
use crate::sqltok::{Token, TokenKind};
use crate::tables::Recorded;

/// Nesting an expression may have.
const MAX_DEPTH: usize = 8;
/// The character set number of bytes.
const BINARY_CHARSET: u16 = 63;

/// What an expression is computed against.
pub(crate) struct Env<'a> {
    pub(crate) spec: Option<&'a CatalogSpec>,
    pub(crate) recorded: &'a Recorded<'a>,
    pub(crate) req: &'a QueryRequest<'a>,
}

/// The value of the expression `toks` is, or `None` when it is not known.
pub(crate) fn evaluate(env: &Env<'_>, toks: &[Token]) -> Option<Literal> {
    evaluate_at(env, toks, 0)
}

fn evaluate_at(env: &Env<'_>, toks: &[Token], depth: usize) -> Option<Literal> {
    if depth > MAX_DEPTH || toks.is_empty() {
        return None;
    }
    let mut cur = Cursor {
        req: env.req,
        toks,
        at: 0,
    };
    if let Some(v) = primary(env, &mut cur, depth)
        && cur.done()
    {
        return bounded(v);
    }
    recorded(env, toks).and_then(bounded)
}

fn bounded(v: Literal) -> Option<Literal> {
    let len = match &v {
        Literal::Text(t) | Literal::Number(t) => t.len(),
        Literal::Binary(b) => b.len(),
        _ => 0,
    };
    (len <= MAX_VALUE).then_some(v)
}

fn primary(env: &Env<'_>, cur: &mut Cursor<'_>, depth: usize) -> Option<Literal> {
    let t = cur.peek()?;
    match t.kind {
        TokenKind::Variable if t.value.starts_with("@@") => {
            cur.advance();
            system_variable(env, &t.value)
        }
        TokenKind::Bits => {
            cur.advance();
            bits(&t.value).map(Literal::Binary)
        }
        TokenKind::Punct if t.value == "(" => {
            let inner = cur.group()?;
            if inner.first().is_some_and(|t| t.is_word("select")) {
                // Without a table the select is the expression itself.
                let item = inner.get(1..).unwrap_or_default();
                if !item.iter().any(|t| t.is_word("from"))
                    && let Some(v) = evaluate_at(env, item, depth + 1)
                {
                    return Some(v);
                }
                return recorded_select(env, inner);
            }
            evaluate_at(env, inner, depth + 1)
        }
        TokenKind::Word
            if matches!(
                t.value.as_str(),
                "_binary" | "_utf8" | "_utf8mb3" | "_utf8mb4" | "_latin1"
            ) =>
        {
            cur.advance();
            let v = value::literal(cur)?;
            Some(match (t.value.as_str(), v) {
                ("_binary", Literal::Text(s)) => Literal::Binary(s.into_bytes()),
                (_, v) => v,
            })
        }
        TokenKind::Word if cur.peek_at(1).is_some_and(|t| t.is_punct("(")) => {
            let name = t.value.clone();
            if !FUNCTIONS.contains(&name.as_str()) {
                // `now()` and its synonyms are literals.
                return value::literal(cur);
            }
            cur.advance();
            let inner = cur.group()?;
            let mut args = Vec::new();
            if !inner.is_empty() {
                for item in list(inner) {
                    args.push(evaluate_at(env, item, depth + 1)?);
                    if args.len() > 64 {
                        return None;
                    }
                }
            }
            apply(env, &name, &args)
        }
        _ => value::literal(cur),
    }
}

/// The functions this module computes itself.
pub(crate) const FUNCTIONS: &[&str] = &[
    "concat",
    "unhex",
    "hex",
    "length",
    "octet_length",
    "load_file",
    "char",
    "replace",
    "from_base64",
    "lower",
    "lcase",
    "upper",
    "ucase",
];

/// The bytes of a value as a string function sees them.
fn bytes_of(env: &Env<'_>, v: &Literal) -> Option<Vec<u8>> {
    Some(match v {
        Literal::Text(t) => t.clone().into_bytes(),
        Literal::Number(n) => n.clone().into_bytes(),
        Literal::Binary(b) => b.clone(),
        Literal::Now => value::now_at(env.req).into_bytes(),
        Literal::Null | Literal::Default => return None,
    })
}

/// The value of one of [`FUNCTIONS`] for these arguments.
pub(crate) fn apply(env: &Env<'_>, name: &str, args: &[Literal]) -> Option<Literal> {
    if args.iter().any(|a| matches!(a, Literal::Default)) {
        return None;
    }
    let null = args.iter().any(|a| matches!(a, Literal::Null));
    let out = match (name, args) {
        ("concat", [_, ..]) => {
            if null {
                return Some(Literal::Null);
            }
            let mut out = Vec::new();
            let mut binary = false;
            for a in args {
                binary |= matches!(a, Literal::Binary(_));
                out.extend(bytes_of(env, a)?);
                if out.len() > MAX_VALUE {
                    return None;
                }
            }
            text_or_binary(out, binary)
        }
        ("char", [_, ..]) => {
            let mut out = Vec::new();
            for a in args {
                let n: u32 = match a {
                    Literal::Null => continue,
                    Literal::Number(n) | Literal::Text(n) => n.parse().ok()?,
                    _ => return None,
                };
                let bytes = n.to_be_bytes();
                let skip = bytes.iter().take(3).take_while(|&&b| b == 0).count();
                out.extend(bytes.get(skip..)?);
            }
            Literal::Binary(out)
        }
        (_, [_, ..]) if null => Literal::Null,
        ("unhex", [a]) => {
            let digits = bytes_of(env, a)?;
            let digits = std::str::from_utf8(&digits).ok()?;
            // A value with another character is `NULL` with a warning, an odd one is padded;
            // neither is worked out here.
            if !digits.len().is_multiple_of(2) {
                return None;
            }
            Literal::Binary(hex::decode(digits).ok()?)
        }
        ("hex", [a]) => match a {
            Literal::Number(n) => {
                let v: u64 = match n.parse::<i64>() {
                    Ok(v) => v.cast_unsigned(),
                    Err(_) => n.parse().ok()?,
                };
                Literal::Text(format!("{v:X}"))
            }
            a => Literal::Text(hex::encode_upper(bytes_of(env, a)?)),
        },
        ("length" | "octet_length", [a]) => Literal::Number(bytes_of(env, a)?.len().to_string()),
        ("load_file", [a]) => {
            let path = String::from_utf8(bytes_of(env, a)?).ok()?;
            return super::files::read(env.spec?, env.req, &path).map(|c| match c {
                Some(content) => Literal::Binary(content),
                None => Literal::Null,
            });
        }
        ("replace", [s, from, to]) => {
            let binary = matches!(s, Literal::Binary(_));
            let (s, from, to) = (bytes_of(env, s)?, bytes_of(env, from)?, bytes_of(env, to)?);
            let mut out = Vec::new();
            let mut at = 0;
            while at < s.len() {
                if !from.is_empty() && s.get(at..)?.starts_with(&from) {
                    out.extend_from_slice(&to);
                    at = at.saturating_add(from.len());
                } else {
                    out.push(*s.get(at)?);
                    at = at.saturating_add(1);
                }
                if out.len() > MAX_VALUE {
                    return None;
                }
            }
            text_or_binary(out, binary)
        }
        ("from_base64", [a]) => {
            let mut text = bytes_of(env, a)?;
            text.retain(|b| !b.is_ascii_whitespace());
            match base64(&text) {
                Some(b) => Literal::Binary(b),
                None => Literal::Null,
            }
        }
        ("lower" | "lcase" | "upper" | "ucase", [a]) => match a {
            Literal::Binary(b) => Literal::Binary(b.clone()),
            a => {
                let t = String::from_utf8(bytes_of(env, a)?).ok()?;
                if !t.is_ascii() {
                    return None;
                }
                Literal::Text(if name.starts_with('l') {
                    t.to_ascii_lowercase()
                } else {
                    t.to_ascii_uppercase()
                })
            }
        },
        _ => return None,
    };
    bounded(out)
}

fn text_or_binary(bytes: Vec<u8>, binary: bool) -> Literal {
    if binary {
        return Literal::Binary(bytes);
    }
    match String::from_utf8(bytes) {
        Ok(t) => Literal::Text(t),
        Err(e) => Literal::Binary(e.into_bytes()),
    }
}

/// Standard base64 with its padding.
fn base64(text: &[u8]) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let pad = text.iter().rev().take_while(|&&b| b == b'=').count();
    if pad > 2 {
        return None;
    }
    let body = text.get(..text.len() - pad)?;
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in body {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6 | u32::from(v)) & 0xfff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from(acc >> bits & 0xff).ok()?);
        }
    }
    Some(out)
}

/// The bytes of a bit literal's digits, filled from the right.
fn bits(digits: &str) -> Option<Vec<u8>> {
    let digits = digits.as_bytes();
    let byte = |d: &[u8]| u8::from_str_radix(std::str::from_utf8(d).ok()?, 2).ok();
    let lead = digits.len() % 8;
    let mut out = Vec::new();
    if lead != 0 {
        out.push(byte(digits.get(..lead)?)?);
    }
    for chunk in digits.get(lead..)?.chunks(8) {
        out.push(byte(chunk)?);
    }
    Some(out)
}

/// `@@name`, `@@session.name`, `@@global.name`.
fn system_variable(env: &Env<'_>, written: &str) -> Option<Literal> {
    let name = written.trim_start_matches('@');
    let (global, name) = match name.split_once('.') {
        Some(("global", n)) => (true, n),
        Some(("session" | "local", n)) => (false, n),
        _ => (false, name),
    };
    // Booleans and other forms read differently from how they are kept: the recorded
    // evaluator knows each variable's.
    let rule = env.recorded.variables?;
    let lower = format!("@@{}{name}", if global { "global." } else { "" });
    let layout = crate::responder::variable_layout(rule, env.req, &lower)?.ok()?;
    Some(of_cell(layout.column.type_name.as_str(), layout.cell))
}

/// A cell as a value, by the type of its column.
fn of_cell(type_name: &str, cell: Cell) -> Literal {
    let Cell::Value(v) = cell else {
        return Literal::Null;
    };
    let numeric = [
        "tiny",
        "short",
        "int24",
        "long",
        "longlong",
        "newdecimal",
        "float",
        "double",
    ]
    .iter()
    .any(|n| type_name.eq_ignore_ascii_case(n));
    match String::from_utf8(v) {
        Ok(t) if numeric => Literal::Number(t),
        Ok(t) => Literal::Text(t),
        Err(e) => Literal::Binary(e.into_bytes()),
    }
}

/// `SELECT …` as the recorded evaluator answers it: one row of one column.
fn recorded_select(env: &Env<'_>, toks: &[Token]) -> Option<Literal> {
    let r = env.recorded.select(env.req, toks)?;
    if r.error.is_some() || r.rows.len() > 1 {
        return None;
    }
    let columns: &[ColumnDef] = r.columns.as_deref()?;
    let [column] = columns else {
        return None;
    };
    let Some(row) = r.rows.first() else {
        return Some(Literal::Null);
    };
    let [cell] = row.as_slice() else {
        return None;
    };
    let Cell::Value(v) = cell else {
        return Some(Literal::Null);
    };
    let numeric = matches!(column.type_code, 0 | 1 | 2 | 3 | 4 | 5 | 8 | 9 | 246);
    Some(match String::from_utf8(v.clone()) {
        Ok(t) if numeric => Literal::Number(t),
        Ok(t) => Literal::Text(t),
        Err(e) if column.charset == BINARY_CHARSET => Literal::Binary(e.into_bytes()),
        Err(_) => return None,
    })
}

/// The expression as the recorded evaluator computes it (arithmetic, `version()`, …).
fn recorded(env: &Env<'_>, toks: &[Token]) -> Option<Literal> {
    let first = toks.first()?;
    let mut select = vec![Token {
        kind: TokenKind::Word,
        value: "select".into(),
        span: first.span.start..first.span.start,
    }];
    select.extend_from_slice(toks);
    recorded_select(env, &select)
}
