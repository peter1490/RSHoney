//! The Lua 5.1 lexer: tokens as `llex.c` reads them, with the text each one is quoted as in
//! a compile error.

use std::collections::HashSet;
use std::rc::Rc;

use super::parse::{Fault, Kind};

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Tok {
    Name(Rc<[u8]>),
    /// A string and the text the lexer kept for it (with its quotes).
    Str(Rc<[u8]>, Rc<[u8]>),
    Num(f64, Rc<[u8]>),
    /// A reserved word or an operator.
    Sym(&'static str),
    /// Any other byte.
    Char(u8),
    Eof,
}

pub(super) const RESERVED: &[&str] = &[
    "and", "break", "do", "else", "elseif", "end", "false", "for", "function", "if", "in", "local",
    "nil", "not", "or", "repeat", "return", "then", "true", "until", "while",
];

/// The operators and punctuation of one byte read without looking further.
const SINGLE: &[&str] = &[
    "+", "*", "/", "%", "^", "#", "(", ")", "{", "}", "]", ";", ":", ",",
];

pub(super) struct Lexer<'a> {
    src: &'a [u8],
    pos: usize,
    /// Line of the token last read.
    pub(super) line: u32,
    /// Every name read, once: the evaluator compares the allocation, not the bytes.
    names: HashSet<Rc<[u8]>>,
}

/// Whitespace as C's `isspace` sees it.
fn space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

impl<'a> Lexer<'a> {
    pub(super) fn new(src: &'a [u8], first_line: u32) -> Self {
        Lexer {
            src,
            pos: 0,
            line: first_line,
            names: HashSet::new(),
        }
    }

    /// The one allocation of a name.
    pub(super) fn intern(&mut self, name: &[u8]) -> Rc<[u8]> {
        if let Some(known) = self.names.get(name) {
            return Rc::clone(known);
        }
        let new: Rc<[u8]> = Rc::from(name);
        self.names.insert(Rc::clone(&new));
        new
    }

    fn cur(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn bump(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }

    fn newline_next(&self) -> bool {
        matches!(self.cur(), Some(b'\n' | b'\r'))
    }

    /// Consumes a line break; `\n\r` and `\r\n` are one.
    fn newline(&mut self) {
        let old = self.cur();
        self.bump();
        if self.newline_next() && self.cur() != old {
            self.bump();
        }
        self.line = self.line.saturating_add(1);
    }

    fn fault(&self, kind: Kind, near: Option<&[u8]>) -> Fault {
        Fault {
            line: self.line,
            kind,
            near: near.map(<[u8]>::to_vec),
        }
    }

    /// At a `[` or `]`: the level of the long bracket, or `Err` with the count of `=` read when
    /// the second bracket is missing.
    fn bracket(&mut self, buf: &mut Vec<u8>) -> Result<usize, usize> {
        let first = self.cur();
        buf.extend(first);
        self.bump();
        let mut level = 0usize;
        while self.cur() == Some(b'=') {
            buf.push(b'=');
            self.bump();
            level = level.saturating_add(1);
        }
        if self.cur() == first {
            Ok(level)
        } else {
            Err(level)
        }
    }

    /// The rest of a long string or comment, from its second `[`.
    fn long(&mut self, buf: &mut Vec<u8>, level: usize, comment: bool) -> Result<Vec<u8>, Fault> {
        buf.extend(self.cur());
        self.bump();
        if self.newline_next() {
            self.newline();
        }
        let mut body = Vec::new();
        loop {
            match self.cur() {
                None => {
                    let kind = if comment {
                        Kind::UnfinishedLongComment
                    } else {
                        Kind::UnfinishedLongString
                    };
                    return Err(self.fault(kind, Some(b"<eof>")));
                }
                Some(b']') => {
                    let start = self.pos;
                    let mut seen = Vec::new();
                    if self.bracket(&mut seen) == Ok(level) {
                        self.bump();
                        return Ok(body);
                    }
                    body.extend_from_slice(self.src.get(start..self.pos).unwrap_or(&[]));
                }
                Some(b'\n' | b'\r') => {
                    body.push(b'\n');
                    self.newline();
                }
                Some(c) => {
                    body.push(c);
                    self.bump();
                }
            }
        }
    }

    fn quoted(&mut self, quote: u8) -> Result<Tok, Fault> {
        // What the lexer keeps: the delimiter and the processed bytes.
        let mut buf = vec![quote];
        self.bump();
        loop {
            match self.cur() {
                None => return Err(self.fault(Kind::UnfinishedString, Some(b"<eof>"))),
                Some(b'\n' | b'\r') => {
                    return Err(self.fault(Kind::UnfinishedString, Some(&buf)));
                }
                Some(c) if c == quote => {
                    buf.push(c);
                    self.bump();
                    let value = buf.get(1..buf.len().saturating_sub(1)).unwrap_or(&[]);
                    return Ok(Tok::Str(Rc::from(value), Rc::from(buf.as_slice())));
                }
                Some(b'\\') => {
                    self.bump();
                    let Some(e) = self.cur() else { continue };
                    let byte = match e {
                        b'a' => 7,
                        b'b' => 8,
                        b'f' => 12,
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'v' => 11,
                        b'\n' | b'\r' => {
                            buf.push(b'\n');
                            self.newline();
                            continue;
                        }
                        b'0'..=b'9' => {
                            let mut v = 0u32;
                            for _ in 0..3 {
                                let Some(d) = self.cur().filter(u8::is_ascii_digit) else {
                                    break;
                                };
                                v = v.saturating_mul(10).saturating_add(u32::from(d - b'0'));
                                self.bump();
                            }
                            let Ok(byte) = u8::try_from(v) else {
                                return Err(self.fault(Kind::EscapeTooLarge, Some(&buf)));
                            };
                            buf.push(byte);
                            continue;
                        }
                        other => other,
                    };
                    buf.push(byte);
                    self.bump();
                }
                Some(c) => {
                    buf.push(c);
                    self.bump();
                }
            }
        }
    }

    /// Consumes the next byte when it is one of `set` or a NUL: the server's lexer looks the
    /// byte up in a C string, which holds its own terminator.
    fn check_next(&mut self, set: &[u8]) -> bool {
        let found = self.cur().is_some_and(|c| c == 0 || set.contains(&c));
        if found {
            self.bump();
        }
        found
    }

    fn digits_and_dots(&mut self) {
        while self.cur().is_some_and(|c| c.is_ascii_digit() || c == b'.') {
            self.bump();
        }
    }

    /// A number that starts at `start`.
    fn number(&mut self, start: usize) -> Result<Tok, Fault> {
        self.digits_and_dots();
        if self.check_next(b"Ee") {
            self.check_next(b"+-");
        }
        while self
            .cur()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            self.bump();
        }
        let text = self.src.get(start..self.pos).unwrap_or(&[]);
        match str2number(text) {
            Some(n) => Ok(Tok::Num(n, Rc::from(text))),
            None => Err(self.fault(Kind::MalformedNumber, Some(text))),
        }
    }

    /// The next token; `self.line` is then its line.
    pub(super) fn token(&mut self) -> Result<Tok, Fault> {
        loop {
            let Some(c) = self.cur() else {
                return Ok(Tok::Eof);
            };
            return Ok(match c {
                b'\n' | b'\r' => {
                    self.newline();
                    continue;
                }
                c if space(c) => {
                    self.bump();
                    continue;
                }
                b'-' => {
                    self.bump();
                    if self.cur() != Some(b'-') {
                        Tok::Sym("-")
                    } else {
                        self.bump();
                        if self.cur() == Some(b'[') {
                            let mut buf = Vec::new();
                            if let Ok(level) = self.bracket(&mut buf) {
                                self.long(&mut buf, level, true)?;
                                continue;
                            }
                        }
                        while self.cur().is_some() && !self.newline_next() {
                            self.bump();
                        }
                        continue;
                    }
                }
                b'[' => {
                    let start = self.pos;
                    let mut buf = Vec::new();
                    match self.bracket(&mut buf) {
                        Ok(level) => {
                            let body = self.long(&mut buf, level, false)?;
                            let raw = self.src.get(start..self.pos).unwrap_or(&[]);
                            Tok::Str(Rc::from(body.as_slice()), Rc::from(raw))
                        }
                        Err(0) => Tok::Sym("["),
                        Err(_) => {
                            return Err(self.fault(Kind::LongDelimiter, Some(&buf)));
                        }
                    }
                }
                b'=' | b'<' | b'>' | b'~' => {
                    self.bump();
                    let with_eq = self.cur() == Some(b'=');
                    if with_eq {
                        self.bump();
                    }
                    match (c, with_eq) {
                        (b'=', true) => Tok::Sym("=="),
                        (b'<', true) => Tok::Sym("<="),
                        (b'>', true) => Tok::Sym(">="),
                        (b'~', true) => Tok::Sym("~="),
                        (b'=', false) => Tok::Sym("="),
                        (b'<', false) => Tok::Sym("<"),
                        (b'>', false) => Tok::Sym(">"),
                        _ => Tok::Char(c),
                    }
                }
                b'"' | b'\'' => self.quoted(c)?,
                b'.' => {
                    let start = self.pos;
                    self.bump();
                    if self.check_next(b".") {
                        if self.check_next(b".") {
                            Tok::Sym("...")
                        } else {
                            Tok::Sym("..")
                        }
                    } else if self.cur().is_some_and(|c| c.is_ascii_digit()) {
                        self.number(start)?
                    } else {
                        Tok::Sym(".")
                    }
                }
                c if c.is_ascii_digit() => self.number(self.pos)?,
                c if c.is_ascii_alphabetic() || c == b'_' => {
                    let start = self.pos;
                    while self
                        .cur()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
                    {
                        self.bump();
                    }
                    let word = self.src.get(start..self.pos).unwrap_or(&[]);
                    match RESERVED.iter().find(|r| r.as_bytes() == word) {
                        Some(r) => Tok::Sym(r),
                        None => Tok::Name(self.intern(word)),
                    }
                }
                c => {
                    self.bump();
                    SINGLE
                        .iter()
                        .find(|s| s.as_bytes() == [c])
                        .map_or(Tok::Char(c), |s| Tok::Sym(s))
                }
            });
        }
    }
}

/// The value of the hexadecimal digits of `s`, and how many there were.
fn hex(s: &[u8]) -> (f64, usize) {
    let mut v = 0.0f64;
    let mut n = 0usize;
    for &c in s {
        let Some(d) = char::from(c).to_digit(16) else {
            break;
        };
        v = v * 16.0 + f64::from(d);
        n += 1;
    }
    (v, n)
}

/// A numeral as `luaO_str2d` reads one: what C's `strtod` takes, spaces around it allowed,
/// and nothing after a NUL.
pub(super) fn str2number(text: &[u8]) -> Option<f64> {
    let text = crate::persona::before_zero(text);
    let start = text.iter().position(|&c| !space(c))?;
    let end = text.iter().rposition(|&c| !space(c))?;
    let mut s = text.get(start..=end)?;
    let negative = s.first() == Some(&b'-');
    if matches!(s.first(), Some(b'+' | b'-')) {
        s = s.get(1..)?;
    }
    let value = if let Some(rest) = s.strip_prefix(b"0x").or_else(|| s.strip_prefix(b"0X")) {
        let (mut v, n) = hex(rest);
        let mut rest = rest.get(n..)?;
        let mut digits = n;
        if let Some(frac) = rest.strip_prefix(b".") {
            let (f, m) = hex(frac);
            v += f / 16f64.powi(i32::try_from(m).ok()?);
            digits += m;
            rest = frac.get(m..)?;
        }
        if digits == 0 {
            return None;
        }
        if let Some(exp) = rest.strip_prefix(b"p").or_else(|| rest.strip_prefix(b"P")) {
            let exp: i32 = std::str::from_utf8(exp).ok()?.parse().ok()?;
            v *= 2f64.powi(exp);
            rest = &[];
        }
        rest.is_empty().then_some(v)?
    } else {
        let t = std::str::from_utf8(s).ok()?;
        let lower = t.to_ascii_lowercase();
        if matches!(lower.as_str(), "inf" | "infinity") {
            f64::INFINITY
        } else if lower == "nan" {
            f64::NAN
        } else if t
            .bytes()
            .all(|c| c.is_ascii_digit() || b".eE+-".contains(&c))
            && t.starts_with(|c: char| c.is_ascii_digit() || c == '.')
        {
            t.parse().ok()?
        } else {
            return None;
        }
    };
    Some(if negative { -value } else { value })
}
