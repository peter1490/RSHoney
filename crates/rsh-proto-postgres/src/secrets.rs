//! Account passwords written in SQL text: found so that they can be reported as credentials,
//! and cut out of the text before it goes into an event.
//!
//! One rule covers the statement forms: a literal introduced by `IDENTIFIED …` or by a word
//! ending in `password` (with the signs and words that may stand between) is a secret,
//! wherever that appears. A string literal that itself holds such a statement, a connection
//! string or a URL with a password is searched the same way, so wrappers (`PREPARE … FROM`,
//! `EXECUTE IMMEDIATE`, dollar-quoted bodies, `dblink`) need no list of their own. Nothing
//! here changes what the engine answers. The same file is used by the MySQL and PostgreSQL
//! engines.
//!
//! The engines cut their own events with this. A caller that takes other text from a statement
//! (a target, a file name, an object name) cuts it the same way: [`find`] the statement's
//! secrets, then [`Found::cut_value`] each text.

use std::collections::BTreeMap;
use std::ops::Range;

use crate::sqltok::{Dialect, Token, TokenKind, decode_hex, tokenize, unescape_byte};

/// Strings inside strings that are searched.
const MAX_DEPTH: u8 = 3;
/// Tokens allowed between a word and the literal it introduces.
const MAX_STEPS: usize = 16;
/// Longest account name kept.
const MAX_NAME: usize = 256;
/// What replaces a secret in a text.
pub const REDACTED: &str = "<redacted>";

/// One password (or stored hash) written in a statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Secret {
    /// Bytes of the text that hold it (the whole literal).
    pub span: Range<usize>,
    /// The literal as the tokenizer reads it.
    pub literal: String,
    /// The password or hash; empty for a placeholder.
    pub value: Vec<u8>,
    /// Set when the value is a stored password hash rather than a password.
    pub scheme: Option<String>,
    /// The account the statement is about, when it names one.
    pub account: Option<String>,
    /// The secret is the bound parameter with this position (from 0).
    pub param: Option<usize>,
}

/// The secrets of one text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// In order of position.
    pub secrets: Vec<Secret>,
    /// The text was too long to tokenise and its rest mentions a password: nothing after
    /// this position may be shown.
    pub cut: Option<usize>,
}

impl Found {
    /// No secret, and nothing that must be left out.
    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty() && self.cut.is_none()
    }

    /// `text` with every literal that holds a secret replaced.
    pub fn redact(&self, text: &[u8]) -> Vec<u8> {
        let end = self.cut.unwrap_or(text.len()).min(text.len());
        let mut out = Vec::with_capacity(end);
        let mut done = 0;
        for s in self.secrets.iter().filter(|s| s.param.is_none()) {
            // Two secrets may share one literal.
            if s.span.start < done || s.span.end > end {
                continue;
            }
            out.extend_from_slice(text.get(done..s.span.start).unwrap_or_default());
            out.push(b'\'');
            out.extend_from_slice(REDACTED.as_bytes());
            out.push(b'\'');
            done = s.span.end;
        }
        out.extend_from_slice(text.get(done..end).unwrap_or_default());
        if self.cut.is_some() {
            out.push(b' ');
            out.extend_from_slice(REDACTED.as_bytes());
        }
        out
    }

    /// Whether a value reported elsewhere (a classification target) is one of the literals.
    pub fn hides(&self, value: &str) -> bool {
        self.secrets.iter().any(|s| {
            s.param.is_none()
                && !value.is_empty()
                // Reported values may have been cut at a length limit.
                && (s.literal == value || (value.len() >= 128 && s.literal.starts_with(value)))
        })
    }

    /// `value` — a text taken from the statement, such as a connection target, a file name or
    /// an object name — with any password it holds cut; `None` when it holds none.
    pub fn cut_value(&self, value: &str, dialect: &Dialect, max_tokens: usize) -> Option<String> {
        let written = |pw: &[u8]| {
            // A short password inside a longer text is most likely a coincidence.
            !pw.is_empty()
                && (value.as_bytes() == pw
                    || (pw.len() >= 4 && value.as_bytes().windows(pw.len()).any(|w| w == pw)))
        };
        if value.is_empty() {
            None
        } else if self.hides(value)
            || self.secrets.iter().any(|s| written(&s.value))
            || !conninfo(value).is_empty()
        {
            Some(REDACTED.to_owned())
        } else {
            let own = find(value.as_bytes(), dialect, max_tokens);
            (!own.is_empty())
                .then(|| String::from_utf8_lossy(&own.redact(value.as_bytes())).into_owned())
        }
    }
}

/// Cheap test for the words without which a text holds no secret.
fn mentions(text: &[u8]) -> bool {
    const HINTS: [&[u8]; 6] = [
        b"password",
        b"passwd",
        b"identified",
        b"authentication_string",
        b"pwd=",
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
    while steps < MAX_STEPS {
        steps += 1;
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
            if !t.get(k).is_some_and(|p| p.is_word("or")) {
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

/// The bytes a literal stands for, without the loss of a conversion to text.
fn literal_bytes(text: &[u8], tok: &Token, dialect: &Dialect) -> Vec<u8> {
    let s = text.get(tok.span.clone()).unwrap_or_default();
    if tok.kind == TokenKind::Hex {
        return decode_hex(&tok.value).unwrap_or_else(|| tok.value.clone().into_bytes());
    }
    if dialect.dollar_quoting && s.first() == Some(&b'$') {
        let tag = s
            .iter()
            .skip(1)
            .position(|&b| b == b'$')
            .map_or(s.len(), |p| p + 2);
        let body = s.get(tag..).unwrap_or_default();
        let close = s.get(..tag).unwrap_or_default();
        return body.strip_suffix(close).unwrap_or(body).to_vec();
    }
    let Some(open) = s.iter().position(|&b| b == b'\'' || b == b'"') else {
        return tok.value.clone().into_bytes();
    };
    let quote = s.get(open).copied().unwrap_or(b'\'');
    let e_string = s.get(..open).is_some_and(|p| p.eq_ignore_ascii_case(b"e"));
    let escapes = dialect.backslash_escapes || e_string;
    let mut out = Vec::new();
    let mut i = open + 1;
    while let Some(&c) = s.get(i) {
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
    }
    out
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
fn unicode_escapes(s: &[u8], escape: u8) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&c) = s.get(i) {
        let rest = s.get(i + 1..).unwrap_or_default();
        let (skip, width) = match rest.first() {
            _ if c != escape => (0, 0),
            Some(&n) if n == escape => {
                out.push(escape);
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
    }
    out
}

/// The value of the string at `at`, with the escapes of a Unicode string and its `UESCAPE`.
fn value_of(text: &[u8], t: &[Token], at: usize, dialect: &Dialect) -> Vec<u8> {
    let Some(tok) = t.get(at) else {
        return Vec::new();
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

/// Passwords in a connection string (`host=… password=…`) or a URL with user information.
fn conninfo(s: &str) -> Vec<(Vec<u8>, Option<String>)> {
    let mut out = Vec::new();
    if let Some((_, rest)) = s.split_once("://") {
        let authority = rest
            .split(|c: char| c == '/' || c == '?' || c.is_ascii_whitespace())
            .next()
            .unwrap_or_default();
        if let Some((info, _)) = authority.rsplit_once('@')
            && let Some((user, pw)) = info.split_once(':')
        {
            out.push((
                pw.as_bytes().to_vec(),
                (!user.is_empty()).then(|| truncate(user, MAX_NAME)),
            ));
        }
    }
    // `key=value` pairs. What ends an unquoted value depends on the kind of string.
    let lower = s.to_ascii_lowercase();
    let pair = |key: &str| -> Option<String> {
        let (at, before) = lower.match_indices(key).find_map(|(i, _)| {
            let before = lower.get(..i).and_then(|p| p.chars().next_back());
            before
                .is_none_or(|c| c.is_ascii_whitespace() || matches!(c, ';' | '&' | '?'))
                .then_some((i, before))
        })?;
        let rest = s.get(at + key.len()..)?.trim_start();
        let rest = rest.strip_prefix('=')?.trim_start();
        let v = if let Some(q) = rest.strip_prefix('\'') {
            q.split('\'').next()
        } else if let Some(braced) = rest.strip_prefix('{') {
            braced.split('}').next()
        } else if matches!(before, Some('?' | '&')) {
            // A URL query: `;` and spaces belong to the value only when encoded.
            rest.split(|c: char| c.is_ascii_whitespace() || matches!(c, '&' | '#'))
                .next()
        } else if semicolon_separated(&lower) {
            rest.split(';').next()
        } else {
            rest.split(|c: char| c.is_ascii_whitespace()).next()
        }?;
        (!v.is_empty() && !v.starts_with('%')).then(|| v.to_owned())
    };
    if let Some(pw) = pair("password").or_else(|| pair("pwd")) {
        let user = pair("user")
            .or_else(|| pair("uid"))
            .map(|u| truncate(&u, MAX_NAME));
        out.push((pw.into_bytes(), user));
    }
    out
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
    let cut = toks.truncated.then(|| t.last().map_or(0, |l| l.span.end));
    let cut = cut.filter(|&c| mentions(text.get(c..).unwrap_or_default()));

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
    for (i, tok) in t.iter().enumerate() {
        let ordinal = params;
        if tok.kind == TokenKind::Param {
            params += 1;
        }
        if let Some((stored, who)) = marked.get(&i) {
            let param = (tok.kind == TokenKind::Param).then(|| {
                // `$n` names its parameter; `?` is counted.
                tok.value
                    .strip_prefix('$')
                    .and_then(|n| n.parse::<usize>().ok())
                    .map_or(ordinal, |n| n.saturating_sub(1))
            });
            let value = if param.is_some() {
                Vec::new()
            } else {
                value_of(text, t, i, dialect)
            };
            secrets.push(Secret {
                span: tok.span.clone(),
                literal: tok.value.clone(),
                scheme: stored
                    .clone()
                    .or_else(|| hash_form(&value).map(str::to_owned)),
                value,
                account: who.clone(),
                param,
            });
        } else if tok.kind == TokenKind::String && depth < MAX_DEPTH {
            // A statement or a connection string inside a string.
            let inner = value_of(text, t, i, dialect);
            if !mentions(&inner)
                && !inner
                    .windows(8)
                    .any(|w| w.eq_ignore_ascii_case(b"password"))
            {
                continue;
            }
            let nested = find_at(&inner, dialect, max_tokens, depth + 1);
            let mut pairs: Vec<(Vec<u8>, Option<String>, Option<String>)> = nested
                .secrets
                .into_iter()
                .filter(|s| s.param.is_none())
                .map(|s| (s.value, s.scheme, s.account))
                .collect();
            if pairs.is_empty() {
                pairs = conninfo(&String::from_utf8_lossy(&inner))
                    .into_iter()
                    .map(|(v, who)| (v, None, who))
                    .collect();
            }
            for (value, scheme, who) in pairs {
                secrets.push(Secret {
                    span: tok.span.clone(),
                    literal: tok.value.clone(),
                    value,
                    scheme,
                    account: who.or_else(|| account_at(&accounts, i)),
                    param: None,
                });
            }
        }
    }
    Found { secrets, cut }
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
    ];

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
            // Nothing of a password is left in the text.
            let clean = String::from_utf8(found.redact(sql.as_bytes())).unwrap();
            assert!(clean.contains("'<redacted>'"), "{clean}");
            for s in &found.secrets {
                assert!(found.hides(&s.literal), "{sql}");
            }
            assert!(
                find(clean.as_bytes(), dialect, 10_000)
                    .secrets
                    .iter()
                    .all(|s| s.value == REDACTED.as_bytes()),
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
            "INSERT INTO t (user, password) VALUES ('a', 'b')",
            "CREATE TABLE t (password text, pw varchar(10) DEFAULT 'x')",
            "SELECT * FROM t WHERE password LIKE 'a%'",
            "SET GLOBAL validate_password.length = 4",
            "SET password_encryption TO scram",
            "ALTER USER x PASSWORD EXPIRE",
            "ALTER ROLE x PASSWORD NULL",
            "CREATE USER u IDENTIFIED BY RANDOM PASSWORD",
            "SELECT 'identified by the police', 'http://example.org/x@y'",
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
        let cut = |v: &str| found.cut_value(v, PG, 100);
        assert_eq!(
            cut("postgresql://u:s3cretpw@h/db").as_deref(),
            Some(REDACTED)
        );
        assert_eq!(cut("s3cretpw-copy").as_deref(), Some(REDACTED));
        assert_eq!(cut("host=h password=other").as_deref(), Some(REDACTED));
        assert_eq!(
            cut("ALTER USER x PASSWORD 'inner'").as_deref(),
            Some("ALTER USER x PASSWORD '<redacted>'")
        );
        for plain in ["", "h", "/etc/passwd", "postgresql://h/db"] {
            assert_eq!(cut(plain), None, "{plain}");
        }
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
    fn a_text_cut_off_by_the_token_limit_shows_no_password() {
        let sql = b"SELECT 1, 2, 3; ALTER USER a IDENTIFIED BY 'tail'";
        let found = find(sql, MY, 4);
        assert!(found.cut.is_some());
        let clean = found.redact(sql);
        assert!(!clean.windows(4).any(|w| w == b"tail"), "{clean:?}");
    }

    proptest! {
        #[test]
        fn any_bytes(data in proptest::collection::vec(any::<u8>(), 0..400), limit in 0usize..64) {
            for dialect in [MY, PG] {
                let mut text = b"ALTER USER x IDENTIFIED BY ".to_vec();
                text.extend_from_slice(&data);
                for t in [data.as_slice(), text.as_slice()] {
                    let found = find(t, dialect, limit);
                    let _ = found.redact(t);
                    for s in &found.secrets {
                        prop_assert!(s.span.end <= t.len() && s.span.start <= s.span.end);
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
                    found.redact(sql.as_bytes()),
                    b"ALTER USER x IDENTIFIED BY '<redacted>'".to_vec()
                );
            }
        }
    }
}
