//! A password leaves a decoy in a credential event only, where it is sealed. The engines cut
//! their own password lines and statements; whatever else a service copies from client text
//! goes through this module.
//!
//! * [`cut_chars`], [`cut_bytes`], [`cut_hex`]: a length limit never keeps the start of a
//!   persona password. [`trim_cut`] does the same for text an engine has already cut.
//! * [`Written`]: the passwords a SQL statement writes, cut from the statement and from texts
//!   taken from it (targets, file names, object names).
//! * [`Presented`]: the passwords one request presented, cut from its other fields.
//! * [`auth_lines`] and [`Held`]: the authentication lines of a line protocol, cut from
//!   anomaly excerpts.
//!
//! Persona passwords written out in full are also cut from every event by the emitter
//! (`Emitter::with_redactor`).

use std::borrow::Cow;

use parking_lot::RwLock;
use rsh_base::{CapturedCredential, CapturedSecret};
use rsh_proto_mysql::secrets::{self, Found, Secret};
use rsh_proto_mysql::sqltok::{Dialect, Token, TokenKind, tokenize};
use serde_json::Value;

use super::auth::REDACTED;

/// Most persona passwords remembered for the length cuts.
const MAX_PASSWORDS: usize = 4096;

/// Passwords shorter than this are not looked for in raw excerpts: they would match by chance.
const MIN_HEX_PASSWORD: usize = 4;

/// The persona passwords of this process. Only used to decide where a length limit may fall
/// and what an excerpt may end with.
static PASSWORDS: RwLock<Vec<Box<[u8]>>> = RwLock::new(Vec::new());

/// Remembers a persona password. Called by `HoneyAuth::from_persona`.
pub(crate) fn register(password: &str) {
    let password = password.as_bytes();
    if password.len() < 2 {
        return;
    }
    let mut all = PASSWORDS.write();
    if all.len() < MAX_PASSWORDS && !all.iter().any(|p| p.as_ref() == password) {
        all.push(password.into());
    }
}

// ---------------------------------------------------------------------------------------------
// Length limits
// ---------------------------------------------------------------------------------------------

/// The longest prefix of `s`, at most `end` bytes long, that ends before any password which
/// runs past it.
fn safe_end(s: &[u8], mut end: usize) -> usize {
    let all = PASSWORDS.read();
    loop {
        let straddling = all.iter().filter_map(|pw| {
            let from = end.saturating_sub(pw.len().saturating_sub(1));
            (from..end.min(s.len()))
                .find(|&i| s.get(i..i.saturating_add(pw.len())) == Some(pw.as_ref()))
        });
        match straddling.min() {
            // `at` is before `end`, so this ends.
            Some(at) => end = at,
            None => return end,
        }
    }
}

/// The first `end` bytes of `s` (a character boundary), a password across the cut replaced
/// whole.
fn cut_at(s: &str, end: usize) -> String {
    let safe = safe_end(s.as_bytes(), end);
    let mut out = s.get(..safe).unwrap_or_default().to_owned();
    if safe < end {
        out.push_str(REDACTED);
    }
    out
}

/// The first `max` characters of `s`.
pub fn cut_chars(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        None => s.to_owned(),
        Some((end, _)) => cut_at(s, end),
    }
}

/// At most `max` bytes of `s`, at a character boundary.
pub fn cut_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    cut_at(s, end)
}

/// The first `max` bytes of `b` in hexadecimal. Persona passwords are replaced before: the
/// emitter cannot see inside hexadecimal.
pub fn cut_hex(b: &[u8], max: usize) -> String {
    let longest = PASSWORDS.read().iter().map(|p| p.len()).max().unwrap_or(0);
    let window = b.get(..max.saturating_add(longest)).unwrap_or(b);
    let clean = without(window);
    hex::encode(clean.get(..max).unwrap_or(&clean))
}

/// `b` with every persona password of [`MIN_HEX_PASSWORD`] bytes or more replaced.
fn without(b: &[u8]) -> Cow<'_, [u8]> {
    let all = PASSWORDS.read();
    let mut out: Cow<'_, [u8]> = Cow::Borrowed(b);
    for pw in all.iter().filter(|p| p.len() >= MIN_HEX_PASSWORD) {
        if out.windows(pw.len()).any(|w| w == pw.as_ref()) {
            out = Cow::Owned(replace(&out, pw, REDACTED.as_bytes()));
        }
    }
    out
}

/// `s` with every occurrence of `needle` (not empty) replaced.
fn replace(s: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while let Some(rest) = s.get(i..).filter(|r| !r.is_empty()) {
        if !needle.is_empty() && rest.starts_with(needle) {
            out.extend_from_slice(with);
            i += needle.len();
        } else {
            out.extend(rest.first());
            i += 1;
        }
    }
    out
}

/// For `s`, which an engine cut at `limit` bytes: when it ends with the start of a persona
/// password, `s` with that start replaced. `None` when `s` was not cut or ends otherwise.
pub fn trim_cut(s: &[u8], limit: usize) -> Option<Vec<u8>> {
    // An engine cuts at a character boundary, at most three bytes short of its limit.
    if s.len().saturating_add(3) < limit {
        return None;
    }
    let all = PASSWORDS.read();
    let start = all
        .iter()
        .filter_map(|pw| {
            (1..pw.len())
                .rev()
                .find(|&n| pw.get(..n).is_some_and(|p| s.ends_with(p)))
        })
        .max()?;
    let mut out = s.get(..s.len().saturating_sub(start))?.to_vec();
    out.extend_from_slice(REDACTED.as_bytes());
    Some(out)
}

/// [`trim_cut`] on every string of `v` whose length is one of `limits` (the limits the
/// session's engine cuts at). True when something changed.
pub(crate) fn trim_cut_values(v: &mut Value, limits: &[usize]) -> bool {
    match v {
        Value::String(s) => {
            // A replaced invalid byte takes three bytes in the text it was cut from as one.
            let grown = s.matches('\u{fffd}').count().saturating_mul(2);
            let cut = limits
                .iter()
                .find(|&&l| s.len().saturating_add(3) >= l && s.len().saturating_sub(grown) <= l);
            match cut.and_then(|&l| trim_cut(s.as_bytes(), l.min(s.len()))) {
                Some(out) => {
                    *s = String::from_utf8_lossy(&out).into_owned();
                    true
                }
                None => false,
            }
        }
        // `|`, not `||`: every item is looked at.
        Value::Array(a) => a
            .iter_mut()
            .fold(false, |hit, x| trim_cut_values(x, limits) | hit),
        Value::Object(o) => o
            .values_mut()
            .fold(false, |hit, x| trim_cut_values(x, limits) | hit),
        _ => false,
    }
}

// ---------------------------------------------------------------------------------------------
// Passwords written in SQL
// ---------------------------------------------------------------------------------------------

/// Most tokens of a statement read to find the passwords it writes.
pub const SQL_TOKENS: usize = 65_536;
/// Most passwords kept for one request.
const MAX_WRITTEN: usize = 256;

/// Transact-SQL, as far as finding passwords needs it.
pub const TSQL: Dialect = Dialect {
    hash_comments: false,
    dash_comment_needs_space: false,
    nested_block_comments: true,
    backtick_identifiers: false,
    // With `QUOTED_IDENTIFIER OFF`, "…" holds a password as well as '…' does.
    double_quote_strings: true,
    backslash_escapes: false,
    dollar_quoting: false,
    e_strings: false,
    hex_0x: true,
    at_variables: true,
    executable_comments: false,
    compound_bodies: false,
    question_params: false,
    identifier_quote: '"',
};

/// Procedures whose arguments at these positions are passwords, with the names of those
/// arguments when they are passed by name.
const PROCEDURES: [(&str, &[usize], &[&str]); 5] = [
    ("sp_addlogin", &[1], &["@passwd"]),
    ("sp_password", &[0, 1], &["@old", "@new"]),
    ("sp_setapprole", &[1], &["@password"]),
    ("sp_addapprole", &[1], &["@password"]),
    ("sp_addlinkedsrvlogin", &[4], &["@rmtpassword"]),
];

/// Whether the argument at `position` (or named `name`) of the procedure `proc` is a password.
pub fn password_argument(proc: &str, name: &str, position: usize) -> bool {
    let proc = proc.rsplit('.').next().unwrap_or(proc);
    let proc = proc.trim_matches(['[', ']', '"']);
    PROCEDURES.iter().any(|(p, positions, names)| {
        proc.eq_ignore_ascii_case(p)
            && if name.is_empty() {
                positions.contains(&position)
            } else {
                names.iter().any(|n| name.eq_ignore_ascii_case(n))
            }
    })
}

/// The passwords a SQL statement writes.
#[derive(Clone)]
pub struct Written {
    found: Found,
    dialect: Dialect,
    transact_sql: bool,
    max_tokens: usize,
}

impl Written {
    /// Reads `statement` as SQL of `dialect` (MySQL or PostgreSQL), at most `max_tokens` of it.
    pub fn in_statement(dialect: &Dialect, statement: &[u8], max_tokens: usize) -> Self {
        Self::read(*dialect, false, statement, max_tokens)
    }

    /// Reads `statement` as Transact-SQL.
    pub fn in_transact_sql(statement: &[u8], max_tokens: usize) -> Self {
        Self::read(TSQL, true, statement, max_tokens)
    }

    fn read(dialect: Dialect, transact_sql: bool, statement: &[u8], max_tokens: usize) -> Self {
        Self {
            found: find_written(statement, &dialect, transact_sql, max_tokens),
            dialect,
            transact_sql,
            max_tokens,
        }
    }

    /// Reads another text of the same request (a statement passed to a procedure, the longer
    /// copy of a cut statement).
    pub fn also_in(&mut self, statement: &[u8]) {
        let found = find_written(statement, &self.dialect, self.transact_sql, self.max_tokens);
        for s in found.secrets {
            self.push(s);
        }
    }

    /// Adds a password known from its place (a procedure argument).
    pub fn add(&mut self, value: &str) {
        if !value.is_empty() {
            self.push(Secret {
                span: 0..0,
                literal: value.to_owned(),
                value: value.as_bytes().to_vec(),
                scheme: None,
                account: None,
                param: None,
            });
        }
    }

    fn push(&mut self, secret: Secret) {
        let known = self
            .found
            .secrets
            .iter()
            .any(|s| s.value == secret.value && s.account == secret.account);
        if !known && self.found.secrets.len() < MAX_WRITTEN {
            self.found.secrets.push(secret);
        }
    }

    /// Whether `value` is exactly one of the passwords.
    pub fn is_password(&self, value: &str) -> bool {
        self.found
            .secrets
            .iter()
            .any(|s| !s.value.is_empty() && s.value == value.as_bytes())
    }

    /// The passwords, in the order they were read.
    pub fn secrets(&self) -> &[Secret] {
        &self.found.secrets
    }

    /// The statement itself (or the same text normalised or cut), without its passwords.
    pub fn statement<'a>(&self, text: &'a str) -> Cow<'a, str> {
        if self.found.is_empty() {
            return Cow::Borrowed(text);
        }
        // Spans are positions in the statement as read: find them again in this copy.
        let own = find_written(
            text.as_bytes(),
            &self.dialect,
            self.transact_sql,
            self.max_tokens,
        );
        let mut out = if own.is_empty() {
            text.as_bytes().to_vec()
        } else {
            own.redact(text.as_bytes())
        };
        // What the copy no longer shows as a password.
        for s in &self.found.secrets {
            for form in [s.literal.as_bytes(), s.value.as_slice()] {
                if form.len() >= 4 && out.windows(form.len()).any(|w| w == form) {
                    out = replace(&out, form, secrets::REDACTED.as_bytes());
                }
            }
        }
        Cow::Owned(String::from_utf8_lossy(&out).into_owned())
    }

    /// A text taken from the statement (a target, a file name), without its passwords.
    pub fn value<'a>(&self, value: &'a str) -> Cow<'a, str> {
        match self.found.cut_value(value, &self.dialect, self.max_tokens) {
            Some(cut) => Cow::Owned(cut),
            None => Cow::Borrowed(value),
        }
    }
}

fn find_written(text: &[u8], dialect: &Dialect, tsql: bool, max_tokens: usize) -> Found {
    let mut found = secrets::find(text, dialect, max_tokens);
    if tsql {
        transact_sql(text, max_tokens, &mut found);
    }
    found
}

/// The forms of Transact-SQL the shared rules do not know: `SECRET = '…'` and the positional
/// password arguments of [`PROCEDURES`].
fn transact_sql(statement: &[u8], max_tokens: usize, found: &mut Found) {
    let tokens = tokenize(statement, &TSQL, max_tokens).tokens;
    let t = tokens.as_slice();
    let mut add = |at: &Token| {
        if at.kind == TokenKind::String && !found.secrets.iter().any(|s| s.span == at.span) {
            found.secrets.push(Secret {
                span: at.span.clone(),
                literal: at.value.clone(),
                value: at.value.clone().into_bytes(),
                scheme: None,
                account: None,
                param: None,
            });
        }
    };
    for (i, tok) in t.iter().enumerate() {
        if tok.is_word("secret")
            && t.get(i + 1).is_some_and(|p| p.value == "=")
            && let Some(v) = t.get(i + 2)
        {
            add(v);
        }
        if tok.kind != TokenKind::Word || !PROCEDURES.iter().any(|(p, ..)| tok.value == *p) {
            continue;
        }
        // Arguments: `value` or `@name = value`, separated by commas.
        let mut position = 0;
        let mut name = String::new();
        for (k, arg) in t.iter().enumerate().skip(i + 1) {
            let named = t.get(k + 1).is_some_and(|p| p.value == "=");
            if arg.is_punct(";") {
                break;
            } else if arg.is_punct(",") {
                position += 1;
                name.clear();
            } else if arg.kind == TokenKind::Variable && named {
                name.clone_from(&arg.value);
            } else if password_argument(&tok.value, &name, position) {
                add(arg);
            }
        }
    }
    found.secrets.sort_by_key(|s| s.span.start);
}

// ---------------------------------------------------------------------------------------------
// Passwords a request presented
// ---------------------------------------------------------------------------------------------

/// The passwords one request presented. A copy of one in another field of the request is cut:
/// a whole value, the value of a `name=value` pair, the credential of an authorization header.
/// Parts of longer words are left alone, so that a password such as `admin` does not erase the
/// path `/admin`.
pub struct Presented {
    passwords: Vec<Vec<u8>>,
}

impl Presented {
    /// The passwords and tokens among `credentials`.
    pub fn of<'a>(credentials: impl IntoIterator<Item = &'a CapturedCredential>) -> Self {
        let passwords = credentials
            .into_iter()
            .filter_map(|c| match &c.secret {
                CapturedSecret::Plaintext { password } => Some(password.clone().into_bytes()),
                CapturedSecret::PlaintextBytes { password } => Some(password.clone()),
                CapturedSecret::Hash { value, .. } => Some(value.clone().into_bytes()),
                _ => None,
            })
            .filter(|p| !p.is_empty())
            .collect();
        Self { passwords }
    }

    fn is_password(&self, v: &str) -> bool {
        self.passwords.iter().any(|p| {
            v.as_bytes() == p.as_slice()
                || percent_decode(v, false) == *p
                || percent_decode(v, true) == *p
        })
    }

    /// The value of the header `name` without the password it carries; `None` when it carries
    /// none.
    pub fn header(&self, name: &str, value: &str) -> Option<String> {
        let name = name.trim().to_ascii_lowercase();
        if name == "authorization" || name == "proxy-authorization" {
            let (scheme, credential) = value.trim().split_once(' ')?;
            let credential = credential.trim_start();
            // Basic carries a password by definition; another scheme only when it was
            // captured as one.
            let carries = !credential.is_empty()
                && (scheme.eq_ignore_ascii_case("basic") || self.is_password(credential));
            return carries.then(|| format!("{scheme} {REDACTED}"));
        }
        self.text(value)
    }

    /// [`Presented::text`] on every string of `v`.
    pub(crate) fn cut_values(&self, v: &mut Value) {
        match v {
            Value::String(s) => {
                if let Some(cut) = self.text(s) {
                    *s = cut;
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|x| self.cut_values(x)),
            Value::Object(o) => o.values_mut().for_each(|x| self.cut_values(x)),
            _ => {}
        }
    }

    /// `text` (a header value, a URL, a query string) without the passwords; `None` when it
    /// holds none.
    pub fn text(&self, text: &str) -> Option<String> {
        if self.is_password(text) {
            return Some(REDACTED.to_owned());
        }
        let mut out = String::with_capacity(text.len());
        let mut hit = false;
        let separator = |c: char| matches!(c, '&' | ';' | '?' | '#' | ',' | ' ' | '\t');
        for piece in text.split_inclusive(separator) {
            let (body, end) = match piece.char_indices().next_back() {
                Some((i, c)) if separator(c) => piece.split_at(i),
                _ => (piece, ""),
            };
            match body.split_once('=') {
                Some((key, value))
                    if !value.is_empty() && self.is_password(value.trim_matches('"')) =>
                {
                    hit = true;
                    out.push_str(key);
                    out.push('=');
                    out.push_str(REDACTED);
                }
                _ => out.push_str(body),
            }
            out.push_str(end);
        }
        let without_userinfo = url_userinfo(&out);
        hit |= without_userinfo.is_some();
        hit.then(|| without_userinfo.unwrap_or(out))
    }
}

/// `text` with the password of a URL's `user:password@` cut; `None` when it has none.
pub fn url_userinfo(text: &str) -> Option<String> {
    let (scheme, rest) = text.split_once("://")?;
    let end = rest
        .find(|c: char| c == '/' || c == '?' || c == '#' || c.is_ascii_whitespace())
        .unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let (info, host) = authority.rsplit_once('@')?;
    let (user, password) = info.split_once(':')?;
    (!password.is_empty() && password != REDACTED)
        .then(|| format!("{scheme}://{user}:{REDACTED}@{host}{tail}"))
}

/// `%XX` decoded (and `+` as a space in a form).
fn percent_decode(s: &str, plus: bool) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let hex = |k: usize| b.get(k).and_then(|&d| char::from(d).to_digit(16));
        match (c, hex(i + 1), hex(i + 2)) {
            (b'%', Some(high), Some(low)) => {
                out.extend(u8::try_from(high * 16 + low).ok());
                i += 3;
                continue;
            }
            (b'+', ..) if plus => out.push(b' '),
            _ => out.push(c),
        }
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Line protocols
// ---------------------------------------------------------------------------------------------

/// Whether `verb` (any case) starts a line that carries a password or a proof of one.
pub fn is_auth_verb(verb: &str) -> bool {
    [
        "PASS",
        "ACCT",
        "APOP",
        "AUTH",
        "XAUTH",
        "LOGIN",
        "AUTHENTICATE",
    ]
    .iter()
    .any(|v| verb.eq_ignore_ascii_case(v))
}

/// `excerpt` of a line protocol's input with the arguments of authentication lines cut, and
/// every line after one (SASL responses, IMAP literals); `None` when it has none.
pub fn auth_lines(excerpt: &[u8]) -> Option<Vec<u8>> {
    let mut at = 0;
    for line in excerpt.split_inclusive(|&b| b == b'\n') {
        let start = at;
        at += line.len();
        let text_end = line
            .iter()
            .rposition(|&b| !matches!(b, b'\r' | b'\n'))
            .map_or(0, |p| p + 1);
        let text = line.get(..text_end).unwrap_or_default();
        // Words with their end positions; bytes such as Telnet commands may come first.
        let mut words = Vec::new();
        let mut from = None;
        for (i, &b) in text.iter().chain([&b' ']).enumerate() {
            if b.is_ascii_graphic() {
                from.get_or_insert(i);
            } else if let Some(f) = from.take() {
                words.push((text.get(f..i).unwrap_or_default(), i));
                if words.len() == 3 {
                    break;
                }
            }
        }
        let is = |k: usize, v: &[&str]| {
            words
                .get(k)
                .is_some_and(|(w, _)| v.iter().any(|v| w.eq_ignore_ascii_case(v.as_bytes())))
        };
        // The number of words kept: the verb and a mechanism name, after an IMAP tag.
        let tagged = words.len() == 3;
        let keep = if is(0, &["PASS", "ACCT", "APOP", "LOGIN"]) {
            1
        } else if is(0, &["AUTH", "XAUTH", "AUTHENTICATE"]) || (tagged && is(1, &["LOGIN"])) {
            2
        } else if tagged && is(1, &["AUTHENTICATE"]) {
            3
        } else {
            continue;
        };
        let kept = words.get(keep.min(words.len()).saturating_sub(1));
        let kept_end = kept.map_or(text_end, |w| w.1);
        // Nothing to hide after the verb: look at the next line.
        if kept_end >= text_end && at >= excerpt.len() {
            continue;
        }
        let mut out = excerpt.get(..start + kept_end).unwrap_or_default().to_vec();
        if kept_end < text_end {
            out.push(b' ');
            out.extend_from_slice(REDACTED.as_bytes());
        }
        out.extend_from_slice(line.get(text_end..).unwrap_or_default());
        if at < excerpt.len() {
            out.extend_from_slice(REDACTED.as_bytes());
        }
        return (out != excerpt).then_some(out);
    }
    None
}

/// Most anomaly events held until their command is known.
const MAX_HELD: usize = 32;

/// The anomaly events of the command being read, held until the engine reports the command:
/// only then is it known whether their excerpts are part of an authentication.
#[derive(Debug, Default)]
pub struct Held(Vec<rsh_core::Event>);

impl Held {
    /// Holds `event`. Past [`MAX_HELD`], its excerpt is dropped and it is returned to be
    /// published at once.
    #[must_use]
    pub fn hold(&mut self, mut event: rsh_core::Event) -> Option<rsh_core::Event> {
        if self.0.len() < MAX_HELD {
            self.0.push(event);
            None
        } else {
            hide_excerpt(&mut event);
            Some(event)
        }
    }

    /// The events held, to publish before their command. `secret`: the command carried a
    /// password, so no excerpt is kept.
    #[must_use]
    pub fn release(&mut self, secret: bool) -> Vec<rsh_core::Event> {
        let mut out = std::mem::take(&mut self.0);
        if secret {
            out.iter_mut().for_each(hide_excerpt);
        }
        out
    }
}

fn hide_excerpt(event: &mut rsh_core::Event) {
    if let Some(a) = event.rshoney.anomaly.as_mut()
        && let Some(excerpt) = a.extra.get_mut("excerpt")
    {
        *excerpt = Value::String(REDACTED.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(password: &str) -> CapturedCredential {
        CapturedCredential {
            mechanism: "basic".into(),
            username: Some("u".into()),
            domain: None,
            workstation: None,
            secret: CapturedSecret::Plaintext {
                password: password.into(),
            },
        }
    }

    #[test]
    fn a_cut_keeps_no_start_of_a_password() {
        register("Cut-Me-Never-17");
        for keep in 0..40 {
            let text = format!("{}Cut-Me-Never-17 tail", "x".repeat(20));
            for out in [cut_chars(&text, keep), cut_bytes(&text, keep)] {
                let kept_whole = out.contains("Cut-Me-Never-17");
                assert!(kept_whole || !out.contains("xC"), "{keep}: {out}");
            }
            let hexed = cut_hex(text.as_bytes(), keep);
            assert!(!hexed.contains(&hex::encode("Cut-")), "{keep}: {hexed}");
        }
        assert_eq!(cut_chars("abc", 3), "abc");
        assert_eq!(cut_chars("abcd", 3), "abc");
        assert_eq!(cut_bytes("éé", 3), "é");
    }

    #[test]
    fn an_engine_cut_is_trimmed() {
        register("Trim-Me-Too-18");
        let cut = [b"x".repeat(56), b"Trim-Me-".to_vec()].concat();
        let out = trim_cut(&cut, 64).unwrap();
        assert!(out.ends_with(b"x[redacted]"), "{out:?}");
        // Shorter than the limit: nothing was cut.
        assert_eq!(trim_cut(b"a Trim-Me-", 64), None);
        let mut v = serde_json::json!({"a": [String::from_utf8(cut).unwrap()], "b": "Trim-Me-"});
        assert!(trim_cut_values(&mut v, &[64]));
        assert!(!v["a"][0].as_str().unwrap().contains("Trim"));
        assert_eq!(v["b"], "Trim-Me-");
    }

    #[test]
    fn transact_sql_passwords() {
        for sql in [
            "CREATE LOGIN bob WITH PASSWORD = N'Sup3r-pass'",
            "ALTER LOGIN bob WITH PASSWORD='Sup3r-pass' OLD_PASSWORD='Sup3r-pass2'",
            "EXEC sp_addlogin 'bob', 'Sup3r-pass'",
            "exec master..sp_addlogin @loginame=N'bob', @passwd=N'Sup3r-pass'",
            "EXEC sp_password 'Sup3r-pass2', 'Sup3r-pass', 'bob'",
            "EXEC sp_addlinkedsrvlogin 'srv', 'false', NULL, 'sa', 'Sup3r-pass'",
            "CREATE CREDENTIAL c WITH IDENTITY = 'x', SECRET = 'Sup3r-pass'",
            "SELECT * FROM OPENROWSET('SQLNCLI', 'Server=h;Uid=u;Pwd=Sup3r-pass;', 'SELECT 1')",
        ] {
            let written = Written::in_transact_sql(sql.as_bytes(), 1000);
            assert!(!written.secrets().is_empty(), "{sql}");
            let clean = written.statement(sql);
            assert!(!clean.contains("Sup3r"), "{clean}");
            assert!(clean.contains("<redacted>"), "{clean}");
        }
        let written = Written::in_transact_sql(b"EXEC sp_addlogin 'bob'", 100);
        assert!(written.secrets().is_empty());
        assert!(password_argument("[sp_password]", "", 1));
        assert!(!password_argument("sp_password", "", 2));
        assert!(!password_argument("sp_who", "", 1));
    }

    #[test]
    fn presented_passwords_leave_other_text_alone() {
        let p = Presented::of([&plain("admin"), &plain("p@ss word")]);
        assert_eq!(p.text("/admin/admin.php"), None);
        assert_eq!(
            p.text("/admin?user=admin&pass=p%40ss+word&x=1").as_deref(),
            Some("/admin?user=[redacted]&pass=[redacted]&x=1")
        );
        assert_eq!(
            p.header("Cookie", "sid=1; pw=p%40ss%20word").as_deref(),
            Some("sid=1; pw=[redacted]")
        );
        assert_eq!(
            p.header("Authorization", "Basic dTpwQHNz").as_deref(),
            Some("Basic [redacted]")
        );
        assert_eq!(p.header("authorization", "NTLM TlRMTVNTUAAB"), None);
        assert_eq!(
            p.text("http://bob:hunter2@h/x").as_deref(),
            Some("http://bob:[redacted]@h/x")
        );
        assert_eq!(p.header("Host", "admin.example"), None);
    }

    #[test]
    fn authentication_lines_of_an_excerpt_are_cut() {
        for (input, want) in [
            (&b"PASS s3cret\n"[..], Some(&b"PASS [redacted]\n"[..])),
            (b"a1 LOGIN bob s3cret\n", Some(b"a1 LOGIN [redacted]\n")),
            (
                b"AUTH PLAIN AGEAcGFzcw==\n",
                Some(b"AUTH PLAIN [redacted]\n"),
            ),
            (
                b"EHLO x\r\nAUTH LOGIN\r\ndXNlcg==\r\ncGFzcw==\r\n",
                Some(b"EHLO x\r\nAUTH LOGIN\r\n[redacted]"),
            ),
            (
                b"a AUTHENTICATE PLAIN AGEAcGFzcw==",
                Some(b"a AUTHENTICATE PLAIN [redacted]"),
            ),
            (b"\xff\xf4PASS x", Some(b"\xff\xf4PASS [redacted]")),
            (b"NOOP\n", None),
            (b"EHLO login\r\nQUIT\r\n", None),
            (b"AUTH LOGIN\n", None),
        ] {
            let out = auth_lines(input);
            assert_eq!(
                out.as_deref().map(String::from_utf8_lossy),
                want.map(String::from_utf8_lossy),
                "{:?}",
                String::from_utf8_lossy(input)
            );
        }
    }

    proptest::proptest! {
        #[test]
        fn any_bytes(data in proptest::collection::vec(proptest::num::u8::ANY, 0..300), n in 0usize..80) {
            register("any-bytes-pass");
            let _ = auth_lines(&data);
            let _ = trim_cut(&data, n);
            let text = String::from_utf8_lossy(&data);
            let _ = (cut_chars(&text, n), cut_bytes(&text, n), cut_hex(&data, n), url_userinfo(&text));
            let p = Presented::of([&plain("pw")]);
            let _ = (p.text(&text), p.header("authorization", &text));
            let w = Written::in_transact_sql(&data, n);
            let _ = (w.statement(&text), w.value(&text));
        }
    }
}
