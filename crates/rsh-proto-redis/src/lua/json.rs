//! `cjson` as the reference's `lua_cjson.c` does it: the same shapes, key order and errors.
//! Both directions keep their own stack, so that a deep value costs no thread stack.

use super::interp::{Fail, Interp, Run, STEP_ENTRIES};
use super::value::{Table, Val, format_g};
use crate::data_types::LuaJsonSpec;

/// Largest array index that may be longer than twice its items, `encode_sparse_safe`.
const SPARSE_SAFE: f64 = 10.0;
/// `encode_sparse_ratio`.
const SPARSE_RATIO: f64 = 2.0;

fn quote(s: &[u8], out: &mut Vec<u8>) {
    out.push(b'"');
    for &c in s {
        match c {
            b'"' | b'\\' | b'/' => out.extend_from_slice(&[b'\\', c]),
            8 => out.extend_from_slice(b"\\b"),
            12 => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            c if c < 0x20 || c == 0x7f => {
                out.extend_from_slice(format!("\\u{c:04x}").as_bytes());
            }
            c => out.push(c),
        }
    }
    out.push(b'"');
}

fn raise(it: &Interp<'_>, template: &str, values: &[(&str, &[u8])]) -> Fail {
    it.raise(&super::fill(template, values))
}

/// A table being written.
enum Open {
    Array {
        table: usize,
        next: u64,
        length: u64,
    },
    Object {
        table: usize,
        after: Val,
        first: bool,
    },
}

/// The length of a table that is written as an array; `None`: it is written as an object
/// (`lua_array_length`).
fn array_length(it: &mut Interp<'_>, t: usize, spec: &LuaJsonSpec) -> Run<Option<u64>> {
    let table = it.get_table(t)?;
    if table.unordered {
        return Err(Fail::Unsupported);
    }
    let (mut largest, mut items, mut walked, mut array) = (0.0f64, 0u64, 0usize, true);
    let mut key = Val::Nil;
    while let Ok((Some((k, _)), passed)) = table.next_counted(&key) {
        walked = walked.saturating_add(passed / STEP_ENTRIES + 1);
        match k {
            Val::Num(n) if n.fract() == 0.0 && n >= 1.0 => {
                largest = largest.max(n);
                items += 1;
            }
            _ => {
                array = false;
                break;
            }
        }
        key = k;
    }
    it.step(walked)?;
    if !array {
        return Ok(None);
    }
    #[allow(clippy::cast_precision_loss)]
    if largest > items as f64 * SPARSE_RATIO && largest > SPARSE_SAFE {
        return Err(raise(it, &spec.sparse, &[]));
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Ok((largest > 0.0).then_some(largest as u64))
}

fn number(it: &Interp<'_>, n: f64, spec: &LuaJsonSpec, out: &mut Vec<u8>) -> Run<()> {
    if !n.is_finite() {
        return Err(raise(it, &spec.number, &[]));
    }
    out.extend_from_slice(format_g(n, 14).as_bytes());
    Ok(())
}

/// Writes a value. A table is only opened: its content is the caller's to write.
fn write(
    it: &mut Interp<'_>,
    v: &Val,
    spec: &LuaJsonSpec,
    out: &mut Vec<u8>,
    open: &mut Vec<Open>,
) -> Run<()> {
    it.step(1)?;
    match v {
        Val::Nil | Val::Null => out.extend_from_slice(b"null"),
        Val::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Val::Num(n) => number(it, *n, spec, out)?,
        Val::Str(s) => {
            it.scan(s.len())?;
            quote(s, out);
        }
        Val::Table(t) => {
            let depth = open.len().saturating_add(1);
            if depth > spec.max_depth as usize {
                let depth = depth.to_string();
                return Err(raise(it, &spec.depth, &[("depth", depth.as_bytes())]));
            }
            it.charge(48)?;
            match array_length(it, *t, spec)? {
                Some(length) => {
                    out.push(b'[');
                    open.push(Open::Array {
                        table: *t,
                        next: 1,
                        length,
                    });
                }
                None => {
                    out.push(b'{');
                    open.push(Open::Object {
                        table: *t,
                        after: Val::Nil,
                        first: true,
                    });
                }
            }
        }
        other => {
            let t = other.type_name().as_bytes();
            return Err(raise(it, &spec.value, &[("type", t)]));
        }
    }
    if out.len() > it.room() {
        return Err(Fail::Budget);
    }
    Ok(())
}

pub(super) fn encode(it: &mut Interp<'_>, v: &Val, spec: &LuaJsonSpec) -> Run<Vec<u8>> {
    let mut out = Vec::new();
    let mut open: Vec<Open> = Vec::new();
    write(it, v, spec, &mut out, &mut open)?;
    while let Some(frame) = open.last_mut() {
        match frame {
            Open::Array {
                table,
                next,
                length,
            } => {
                if *next > *length {
                    out.push(b']');
                    open.pop();
                    continue;
                }
                if *next > 1 {
                    out.push(b',');
                }
                #[allow(clippy::cast_precision_loss)]
                let key = Val::Num(*next as f64);
                *next += 1;
                let v = it.get_table(*table)?.get(&key);
                write(it, &v, spec, &mut out, &mut open)?;
            }
            Open::Object {
                table,
                after,
                first,
            } => {
                let Ok((pair, walked)) = it.get_table(*table)?.next_counted(after) else {
                    return Err(Fail::Unsupported);
                };
                it.step(walked / STEP_ENTRIES)?;
                let Some((k, v)) = pair else {
                    out.push(b'}');
                    open.pop();
                    continue;
                };
                if !std::mem::replace(first, false) {
                    out.push(b',');
                }
                *after = k.clone();
                match &k {
                    Val::Num(n) => {
                        out.push(b'"');
                        number(it, *n, spec, &mut out)?;
                        out.extend_from_slice(b"\":");
                    }
                    Val::Str(s) => {
                        it.scan(s.len())?;
                        quote(s, &mut out);
                        out.push(b':');
                    }
                    other => {
                        let t = other.type_name().as_bytes();
                        return Err(raise(it, &spec.key, &[("type", t)]));
                    }
                }
                write(it, &v, spec, &mut out, &mut open)?;
            }
        }
    }
    Ok(out)
}

// Decoding ------------------------------------------------------------------------------------

enum Token {
    ObjectStart,
    ObjectEnd,
    ArrayStart,
    ArrayEnd,
    Colon,
    Comma,
    End,
    Text(Vec<u8>),
    Number(f64),
    Bool(bool),
    Null,
    Bad(Wrong),
}

#[derive(Clone, Copy)]
enum Wrong {
    Token,
    Number,
    Escape,
    Unicode,
    Unfinished,
}

/// `strtod` at the start of `s`: the number and the bytes it takes.
fn strtod(s: &[u8]) -> Option<(f64, usize)> {
    let negative = s.first() == Some(&b'-');
    let sign = usize::from(matches!(s.first(), Some(b'+' | b'-')));
    let rest = s.get(sign..)?;
    let signed = |v: f64, n: usize| Some((if negative { -v } else { v }, sign + n));
    let starts = |w: &[u8]| {
        rest.get(..w.len())
            .is_some_and(|r| r.eq_ignore_ascii_case(w))
    };
    let run = |from: usize, ok: fn(&u8) -> bool| {
        rest.get(from..)
            .map_or(0, |r| r.iter().take_while(|c| ok(c)).count())
    };
    if starts(b"infinity") {
        return signed(f64::INFINITY, 8);
    }
    if starts(b"inf") {
        return signed(f64::INFINITY, 3);
    }
    if starts(b"nan") {
        let mut n = 3;
        if rest.get(3) == Some(&b'(') {
            let inside = run(4, |c| c.is_ascii_alphanumeric() || *c == b'_');
            if rest.get(4 + inside) == Some(&b')') {
                n = 5 + inside;
            }
        }
        return signed(f64::NAN, n);
    }
    if starts(b"0x") {
        let digit = |c: u8| char::from(c).to_digit(16).map(f64::from);
        let (mut value, mut at, mut digits) = (0.0f64, 2, 0usize);
        while let Some(d) = rest.get(at).and_then(|&c| digit(c)) {
            value = value * 16.0 + d;
            at += 1;
            digits += 1;
        }
        if rest.get(at) == Some(&b'.') {
            let mut scale = 1.0 / 16.0;
            let mut next = at + 1;
            while let Some(d) = rest.get(next).and_then(|&c| digit(c)) {
                value += d * scale;
                scale /= 16.0;
                next += 1;
                digits += 1;
            }
            if digits > 0 {
                at = next;
            }
        }
        if digits == 0 {
            // Only the `0` reads.
            return signed(0.0, 1);
        }
        if matches!(rest.get(at), Some(b'p' | b'P')) {
            let signs = usize::from(matches!(rest.get(at + 1), Some(b'+' | b'-')));
            let n = run(at + 1 + signs, u8::is_ascii_digit);
            if n > 0 {
                let beyond = if rest.get(at + 1) == Some(&b'-') {
                    -9999
                } else {
                    9999
                };
                let exp = rest
                    .get(at + 1..at + 1 + signs + n)
                    .and_then(|t| std::str::from_utf8(t).ok())
                    .and_then(|t| t.parse::<i32>().ok())
                    .unwrap_or(beyond);
                value *= 2f64.powi(exp);
                at += 1 + signs + n;
            }
        }
        return signed(value, at);
    }
    let whole = run(0, u8::is_ascii_digit);
    let mut at = whole;
    let mut fraction = 0;
    if rest.get(at) == Some(&b'.') {
        fraction = run(at + 1, u8::is_ascii_digit);
        at += 1 + fraction;
    }
    if whole + fraction == 0 {
        return None;
    }
    if matches!(rest.get(at), Some(b'e' | b'E')) {
        let signs = usize::from(matches!(rest.get(at + 1), Some(b'+' | b'-')));
        let n = run(at + 1 + signs, u8::is_ascii_digit);
        if n > 0 {
            at += 1 + signs + n;
        }
    }
    let text = std::str::from_utf8(rest.get(..at)?).ok()?;
    signed(text.parse().ok()?, at)
}

struct Reader<'a> {
    s: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    /// The byte at `i`; the text ends with a NUL.
    fn byte(&self, i: usize) -> u8 {
        self.s.get(i).copied().unwrap_or(0)
    }

    fn word(&mut self, w: &[u8]) -> bool {
        let yes = self.s.get(self.at..).is_some_and(|r| r.starts_with(w));
        if yes {
            self.at += w.len();
        }
        yes
    }

    fn hex4(&self, from: usize) -> Option<u32> {
        (from..from + 4).try_fold(0u32, |v, i| {
            Some(v * 16 + char::from(self.byte(i)).to_digit(16)?)
        })
    }

    /// The `\uXXXX` at the reader, appended; `None`: it is not one.
    fn unicode(&mut self, out: &mut Vec<u8>) -> Option<()> {
        let mut code = self.hex4(self.at + 2)?;
        let mut length = 6;
        if code & 0xf800 == 0xd800 {
            if code & 0x400 != 0
                || self.byte(self.at + 6) != b'\\'
                || self.byte(self.at + 7) != b'u'
            {
                return None;
            }
            let low = self.hex4(self.at + 8)?;
            if low & 0xfc00 != 0xdc00 {
                return None;
            }
            code = 0x10000 + (((code & 0x3ff) << 10) | (low & 0x3ff));
            length = 12;
        }
        let c = char::from_u32(code)?;
        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
        self.at += length;
        Some(())
    }

    fn string(&mut self) -> Token {
        self.at += 1;
        let mut out = Vec::new();
        loop {
            match self.byte(self.at) {
                b'"' => {
                    self.at += 1;
                    return Token::Text(out);
                }
                0 => return Token::Bad(Wrong::Unfinished),
                b'\\' => {
                    let c = match self.byte(self.at + 1) {
                        c @ (b'"' | b'\\' | b'/') => c,
                        b'b' => 8,
                        b't' => b'\t',
                        b'n' => b'\n',
                        b'f' => 12,
                        b'r' => b'\r',
                        b'u' => {
                            if self.unicode(&mut out).is_none() {
                                return Token::Bad(Wrong::Unicode);
                            }
                            continue;
                        }
                        _ => return Token::Bad(Wrong::Escape),
                    };
                    out.push(c);
                    self.at += 2;
                }
                c => {
                    out.push(c);
                    self.at += 1;
                }
            }
        }
    }

    fn number(&mut self) -> Token {
        match strtod(self.s.get(self.at..).unwrap_or(&[])) {
            Some((n, used)) => {
                self.at += used;
                Token::Number(n)
            }
            None => Token::Bad(Wrong::Number),
        }
    }

    /// The next token and where it starts; for a wrong one, where it went wrong.
    fn next(&mut self) -> (Token, usize) {
        while matches!(self.byte(self.at), b' ' | b'\t' | b'\r' | b'\n') {
            self.at += 1;
        }
        let start = self.at;
        let single = match self.byte(self.at) {
            b'{' => Some(Token::ObjectStart),
            b'}' => Some(Token::ObjectEnd),
            b'[' => Some(Token::ArrayStart),
            b']' => Some(Token::ArrayEnd),
            b',' => Some(Token::Comma),
            b':' => Some(Token::Colon),
            _ => None,
        };
        if let Some(t) = single {
            self.at += 1;
            return (t, start);
        }
        let token = match self.byte(self.at) {
            0 => Token::End,
            b'"' => self.string(),
            b'-' | b'0'..=b'9' => self.number(),
            c @ (b'f' | b'i' | b'I' | b'n' | b'N' | b't' | b'+') => {
                if self.word(b"true") {
                    Token::Bool(true)
                } else if self.word(b"false") {
                    Token::Bool(false)
                } else if self.word(b"null") {
                    Token::Null
                } else if c == b'+'
                    || self.s.get(self.at..self.at + 3).is_some_and(|w| {
                        w.eq_ignore_ascii_case(b"inf") || w.eq_ignore_ascii_case(b"nan")
                    })
                {
                    self.number()
                } else {
                    Token::Bad(Wrong::Token)
                }
            }
            _ => Token::Bad(Wrong::Token),
        };
        let at = if matches!(token, Token::Bad(_)) {
            self.at
        } else {
            start
        };
        (token, at)
    }
}

/// The error of a token that is not what `expected` says.
fn refused(
    it: &Interp<'_>,
    spec: &LuaJsonSpec,
    expected: &str,
    (token, at): &(Token, usize),
) -> Fail {
    let f = &spec.found;
    let found = match token {
        Token::ObjectStart => &f.object_start,
        Token::ObjectEnd => &f.object_end,
        Token::ArrayStart => &f.array_start,
        Token::ArrayEnd => &f.array_end,
        Token::Colon => &f.colon,
        Token::Comma => &f.comma,
        Token::End => &f.end,
        Token::Text(_) => &f.string,
        Token::Number(_) => &f.number,
        Token::Bool(_) => &f.boolean,
        Token::Null => &f.null,
        Token::Bad(Wrong::Token) => &f.bad_token,
        Token::Bad(Wrong::Number) => &f.bad_number,
        Token::Bad(Wrong::Escape) => &f.bad_escape,
        Token::Bad(Wrong::Unicode) => &f.bad_unicode,
        Token::Bad(Wrong::Unfinished) => &f.unfinished_string,
    };
    let at = at.saturating_add(1).to_string();
    raise(
        it,
        &spec.parse,
        &[
            ("expected", expected.as_bytes()),
            ("found", found.as_bytes()),
            ("at", at.as_bytes()),
        ],
    )
}

/// A table being read.
enum Reading {
    Object { table: usize, key: Val },
    Array { table: usize, index: u64 },
}

/// The key of an object, which `token` should be, and the colon after it.
fn key(
    it: &mut Interp<'_>,
    r: &mut Reader<'_>,
    spec: &LuaJsonSpec,
    token: (Token, usize),
) -> Run<Val> {
    let Token::Text(k) = &token.0 else {
        return Err(refused(it, spec, &spec.expected.key, &token));
    };
    let k = it.string(k)?;
    let colon = r.next();
    if !matches!(colon.0, Token::Colon) {
        return Err(refused(it, spec, &spec.expected.colon, &colon));
    }
    Ok(k)
}

/// What a JSON text decodes to.
pub(super) fn decode(it: &mut Interp<'_>, text: &[u8], spec: &LuaJsonSpec) -> Run<Val> {
    if text.len() >= 2 && (text.first() == Some(&0) || text.get(1) == Some(&0)) {
        return Err(raise(it, &spec.encoding, &[]));
    }
    let mut r = Reader { s: text, at: 0 };
    let mut open: Vec<Reading> = Vec::new();
    let mut token = r.next();
    loop {
        it.step(1)?;
        let mut value = match &token.0 {
            Token::Text(s) => it.string(s)?,
            Token::Number(n) => Val::Num(*n),
            Token::Bool(b) => Val::Bool(*b),
            Token::Null => Val::Null,
            Token::ObjectStart | Token::ArrayStart => {
                let object = matches!(token.0, Token::ObjectStart);
                let depth = open.len().saturating_add(1);
                if depth > spec.max_depth as usize {
                    let (depth, at) = (depth.to_string(), r.at.to_string());
                    return Err(raise(
                        it,
                        &spec.nested,
                        &[("depth", depth.as_bytes()), ("at", at.as_bytes())],
                    ));
                }
                let table = it.table(Table::default())?;
                token = r.next();
                if object {
                    if !matches!(token.0, Token::ObjectEnd) {
                        let k = key(it, &mut r, spec, token)?;
                        open.push(Reading::Object { table, key: k });
                        token = r.next();
                        continue;
                    }
                } else if !matches!(token.0, Token::ArrayEnd) {
                    open.push(Reading::Array { table, index: 1 });
                    continue;
                }
                Val::Table(table)
            }
            _ => return Err(refused(it, spec, &spec.expected.value, &token)),
        };
        // The value is its parent's; a parent that ends is its own parent's.
        loop {
            match open.last_mut() {
                None => {
                    let end = r.next();
                    if !matches!(end.0, Token::End) {
                        return Err(refused(it, spec, &spec.expected.end, &end));
                    }
                    return Ok(value);
                }
                Some(Reading::Object { table, key: k }) => {
                    let table = *table;
                    it.set_raw(table, k, value)?;
                    let after = r.next();
                    match after.0 {
                        Token::ObjectEnd => value = Val::Table(table),
                        Token::Comma => {
                            let next = r.next();
                            *k = key(it, &mut r, spec, next)?;
                            break;
                        }
                        _ => return Err(refused(it, spec, &spec.expected.object_next, &after)),
                    }
                }
                Some(Reading::Array { table, index }) => {
                    let table = *table;
                    #[allow(clippy::cast_precision_loss)]
                    let at = Val::Num(*index as f64);
                    *index += 1;
                    it.set_raw(table, &at, value)?;
                    let after = r.next();
                    match after.0 {
                        Token::ArrayEnd => value = Val::Table(table),
                        Token::Comma => break,
                        _ => return Err(refused(it, spec, &spec.expected.array_next, &after)),
                    }
                }
            }
            open.pop();
        }
        token = r.next();
    }
}
