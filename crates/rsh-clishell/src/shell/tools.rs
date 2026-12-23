//! `dd`, `tee`, `xargs`, `sed`, the digests, `umask`, `ulimit`, `alias`, `date`, `od` and
//! `hexdump`: what droppers use to look at files and to put them together.
//!
//! As everywhere, the words these say are the dialect's; only layouts that every
//! implementation shares (a digest line, a dump) are here. Everything reads and writes the
//! virtual filesystem, and each byte built is charged to the line.

use std::borrow::Cow;
use std::collections::BTreeMap;

use md5::Md5;
use minijinja::value::Value;
use regex::bytes::Regex;
use serde_json::Value as Json;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::builtins::apply_mode;
use super::engine::{Outcome, ShellEngine};
use super::fs::FsError;
use super::input::Measured;
use super::octets;
use super::syntax::{Part, Word};
use super::text;
use crate::engine::{Interaction, Response};
use crate::event::{MissReason, ShellEvent, WriteCause};
use crate::timefmt;

/// How many commands of `sed` one script may hold.
const MAX_SED_COMMANDS: usize = 256;
/// How many arguments, and bytes of them, `xargs` gives one command.
const XARGS_ARGS: usize = 4096;
const XARGS_BYTES: usize = 128 * 1024;
/// How deep one word is followed through aliases.
const MAX_ALIAS_STEPS: usize = 16;

fn x<const N: usize>(pairs: [(&'static str, Value); N]) -> BTreeMap<&'static str, Value> {
    BTreeMap::from(pairs)
}

fn hex_line(digest: &[u8]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// A size as `dd` and friends write their operands: digits, a multiplier letter and `x`
/// products (`1k`, `4kB`, `2b`, `1kx4`).
fn dd_number(s: &str) -> Option<u64> {
    let mut product = 1u64;
    for factor in s.split('x').take(4) {
        let end = factor
            .bytes()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(factor.len());
        let (digits, unit) = factor.split_at_checked(end)?;
        let n: u64 = digits.parse().ok()?;
        let unit: u64 = match unit {
            "" | "c" => 1,
            "w" => 2,
            "b" => 512,
            "k" | "K" | "KiB" => 1 << 10,
            "kB" | "KB" => 1000,
            "M" | "MiB" => 1 << 20,
            "MB" => 1_000_000,
            "G" | "GiB" => 1 << 30,
            "GB" => 1_000_000_000,
            _ => return None,
        };
        product = product.checked_mul(n.checked_mul(unit)?)?;
    }
    Some(product)
}

/// `n` in units of `base`, as GNU `dd` rounds them: one decimal below ten; empty below one
/// unit.
fn human_gnu(n: f64, base: f64, units: [&str; 4]) -> String {
    let mut v = n;
    let mut unit = None;
    for u in units {
        if v < base {
            break;
        }
        v /= base;
        unit = Some(u);
    }
    match unit {
        None => String::new(),
        Some(u) if v < 9.95 => format!("{v:.1} {u}"),
        Some(u) => format!("{v:.0} {u}"),
    }
}

/// `n` as BusyBox writes it: `1000B`, `1.0KB`, `1.9MB`.
fn human_busybox(n: f64) -> String {
    if n < 1024.0 {
        return format!("{n:.0}B");
    }
    let mut v = n / 1024.0;
    let mut unit = "KB";
    for u in ["MB", "GB", "TB"] {
        if v < 1024.0 {
            break;
        }
        v /= 1024.0;
        unit = u;
    }
    format!("{v:.1}{unit}")
}

/// C's `%g` for a positive number of seconds.
fn general(v: f64) -> String {
    if v <= 0.0 || !v.is_finite() {
        return "0".into();
    }
    let trim = |s: &str| {
        if s.contains('.') {
            s.trim_end_matches('0').trim_end_matches('.').to_owned()
        } else {
            s.to_owned()
        }
    };
    let exponent = v.log10().floor() as i32;
    if exponent < -4 {
        let scaled = v / 10f64.powi(exponent);
        format!("{}e-{:02}", trim(&format!("{scaled:.4}")), -exponent)
    } else {
        let decimals = usize::try_from(5 - exponent).unwrap_or(0);
        trim(&format!("{v:.decimals$}"))
    }
}

/// What `dd` was asked to do.
#[derive(Default)]
struct Dd<'a> {
    input: Option<&'a str>,
    output: Option<&'a str>,
    ibs: u64,
    obs: u64,
    count: Option<u64>,
    skip: u64,
    seek: u64,
    notrunc: bool,
    sync: bool,
    /// `status=none` and `status=noxfer`.
    quiet: bool,
    no_transfer: bool,
}

/// One address of a `sed` command.
enum Address {
    Line(u64),
    Last,
    Matches(Regex, String),
}

enum SedOp {
    Substitute {
        re: Regex,
        pattern: String,
        replacement: Vec<Piece>,
        global: bool,
        nth: u64,
        print: bool,
    },
    Delete,
    Print,
    Quit,
    Number,
    Append(Vec<u8>),
    Insert(Vec<u8>),
    Change(Vec<u8>),
}

/// A part of a replacement.
enum Piece {
    Text(Vec<u8>),
    Group(usize),
}

struct SedCommand {
    from: Option<Address>,
    to: Option<Address>,
    negate: bool,
    op: SedOp,
}

/// Why a script does not parse: the dialect key, the character it stopped at (from 1) and
/// the command letter.
struct SedError {
    key: &'static str,
    at: usize,
    command: String,
}

/// Conversions of GNU or BusyBox `dd` that this one does not do.
const DD_CONVERSIONS_NOT_BUILT_IN: &[&str] = &[
    "ascii", "ebcdic", "ibm", "block", "unblock", "lcase", "ucase", "swab", "sparse", "excl",
    "nocreat",
];

impl SedError {
    /// Whether this is a command or flag that real `sed`s have and this one does not.
    fn unimplemented(&self) -> bool {
        let known = match self.key {
            "unknown_command" => "ywrR{}nNgGhHxbt:DPlQTWzeFv~",
            "bad_flag" => "wemM",
            _ => return false,
        };
        !self.command.is_empty() && known.contains(&self.command)
    }
}

struct SedParser<'a> {
    s: &'a [u8],
    i: usize,
    extended: bool,
}

impl SedParser<'_> {
    fn error(&self, key: &'static str, command: &[u8]) -> SedError {
        SedError {
            key,
            at: self.i.min(self.s.len()).max(1),
            command: String::from_utf8_lossy(command).into_owned(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let c = self.peek();
        self.i += usize::from(c.is_some());
        c
    }

    fn skip(&mut self, set: &[u8]) {
        while self.peek().is_some_and(|c| set.contains(&c)) {
            self.i += 1;
        }
    }

    /// Text up to an unescaped `end`, which is consumed; `\end` stands for `end`, other
    /// escapes stay as written.
    fn until(&mut self, end: u8) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            match self.next()? {
                c if c == end => return Some(out),
                b'\\' => {
                    let c = self.next()?;
                    if c != end {
                        out.push(b'\\');
                    }
                    out.push(c);
                }
                c => out.push(c),
            }
        }
    }

    fn regex(&self, pattern: &[u8], icase: bool) -> Result<(Regex, String), SedError> {
        let pattern = String::from_utf8_lossy(pattern).into_owned();
        match text::matcher(&pattern, false, self.extended, icase, false) {
            Ok(re) => Ok((re, pattern)),
            Err(_) => Err(self.error("bad_regex", b"")),
        }
    }

    fn address(&mut self) -> Result<Option<Address>, SedError> {
        match self.peek() {
            Some(b'$') => {
                self.i += 1;
                Ok(Some(Address::Last))
            }
            Some(c) if c.is_ascii_digit() => {
                let mut n = 0u64;
                while let Some(d) = self.peek().filter(u8::is_ascii_digit) {
                    n = n.saturating_mul(10).saturating_add(u64::from(d - b'0'));
                    self.i += 1;
                }
                Ok(Some(Address::Line(n)))
            }
            Some(c @ (b'/' | b'\\')) => {
                self.i += 1;
                let end = if c == b'/' {
                    b'/'
                } else {
                    self.next().unwrap_or(b'/')
                };
                let Some(pattern) = self.until(end) else {
                    return Err(self.error("unterminated_address", b""));
                };
                let icase = self.peek() == Some(b'I');
                self.i += usize::from(icase);
                let (re, pattern) = self.regex(&pattern, icase)?;
                Ok(Some(Address::Matches(re, pattern)))
            }
            _ => Ok(None),
        }
    }

    fn substitute(&mut self) -> Result<SedOp, SedError> {
        let Some(end) = self.next().filter(|c| *c != b'\\' && *c != b'\n') else {
            return Err(self.error("unterminated_command", b"s"));
        };
        let (Some(pattern), Some(with)) = (self.until(end), self.until(end)) else {
            return Err(self.error("unterminated_command", b"s"));
        };
        let (mut global, mut print, mut icase, mut nth) = (false, false, false, 0u64);
        while let Some(c) = self.peek() {
            match c {
                b'g' => global = true,
                b'p' => print = true,
                b'i' | b'I' => icase = true,
                b'0'..=b'9' => {
                    nth = nth.saturating_mul(10).saturating_add(u64::from(c - b'0'));
                }
                b';' | b'\n' | b' ' | b'\t' | b'}' => break,
                _ => {
                    self.i += 1;
                    return Err(self.error("bad_flag", &[c]));
                }
            }
            self.i += 1;
        }
        let (re, pattern) = self.regex(&pattern, icase)?;
        let mut replacement = Vec::new();
        let mut plain = Vec::new();
        let mut it = with.into_iter();
        while let Some(c) = it.next() {
            let group = match c {
                b'&' => Some(0),
                b'\\' => match it.next() {
                    Some(d @ b'0'..=b'9') => Some(usize::from(d - b'0')),
                    Some(b'n') => {
                        plain.push(b'\n');
                        continue;
                    }
                    Some(b't') => {
                        plain.push(b'\t');
                        continue;
                    }
                    Some(b'r') => {
                        plain.push(b'\r');
                        continue;
                    }
                    Some(d) => {
                        plain.push(d);
                        continue;
                    }
                    None => None,
                },
                _ => None,
            };
            match group {
                Some(g) if g < re.captures_len() => {
                    if !plain.is_empty() {
                        replacement.push(Piece::Text(std::mem::take(&mut plain)));
                    }
                    replacement.push(Piece::Group(g));
                }
                Some(_) => return Err(self.error("bad_reference", b"s")),
                None => plain.push(c),
            }
        }
        if !plain.is_empty() {
            replacement.push(Piece::Text(plain));
        }
        Ok(SedOp::Substitute {
            re,
            pattern,
            replacement,
            global,
            nth,
            print,
        })
    }

    /// The text of `a`, `i` and `c`, in the one-line form or after `\`.
    fn text(&mut self) -> Vec<u8> {
        self.skip(b" \t");
        if self.peek() == Some(b'\\') {
            self.i += 1;
            self.skip(b"\n");
        }
        let mut out = Vec::new();
        while let Some(c) = self.next() {
            match c {
                b'\n' => break,
                b'\\' => match self.next() {
                    Some(b'n') => out.push(b'\n'),
                    Some(b't') => out.push(b'\t'),
                    Some(d) => out.push(d),
                    None => {}
                },
                c => out.push(c),
            }
        }
        out
    }

    fn parse(mut self) -> Result<Vec<SedCommand>, SedError> {
        let mut out = Vec::new();
        loop {
            self.skip(b" \t\n;");
            if self.peek().is_none() {
                return Ok(out);
            }
            if out.len() >= MAX_SED_COMMANDS {
                return Err(self.error("unknown_command", b""));
            }
            if self.peek() == Some(b'#') {
                while self.next().is_some_and(|c| c != b'\n') {}
                continue;
            }
            let from = self.address()?;
            let mut to = None;
            if from.is_some() && self.peek() == Some(b',') {
                self.i += 1;
                to = self.address()?;
                if to.is_none() {
                    return Err(self.error("unexpected_comma", b","));
                }
            }
            self.skip(b" \t");
            let mut negate = false;
            while self.peek() == Some(b'!') {
                self.i += 1;
                negate = true;
                self.skip(b" \t");
            }
            let Some(c) = self.next() else {
                return Err(self.error("missing_command", b""));
            };
            let op = match c {
                b's' => self.substitute()?,
                b'd' => SedOp::Delete,
                b'p' => SedOp::Print,
                b'q' => SedOp::Quit,
                b'=' => SedOp::Number,
                b'a' => SedOp::Append(self.text()),
                b'i' => SedOp::Insert(self.text()),
                b'c' => SedOp::Change(self.text()),
                other => return Err(self.error("unknown_command", &[other])),
            };
            if !matches!(op, SedOp::Append(_) | SedOp::Insert(_) | SedOp::Change(_)) {
                self.skip(b" \t");
                if !matches!(self.peek(), None | Some(b';' | b'\n' | b'#' | b'}')) {
                    self.i += 1;
                    return Err(self.error("extra_characters", &[c]));
                }
            }
            out.push(SedCommand {
                from,
                to,
                negate,
                op,
            });
        }
    }
}

/// How `xargs` splits its input; the error is the dialect key of an open quote.
fn xargs_items(
    data: &[u8],
    delimiter: Option<u8>,
    whole_lines: bool,
) -> (Vec<Vec<u8>>, Option<&'static str>) {
    if let Some(d) = delimiter {
        let body = data.strip_suffix(&[d]).unwrap_or(data);
        let items = if data.is_empty() {
            Vec::new()
        } else {
            body.split(|b| *b == d).map(<[u8]>::to_vec).collect()
        };
        return (items, None);
    }
    let mut items = Vec::new();
    let mut item: Vec<u8> = Vec::new();
    let mut started = false;
    let mut it = data.iter().copied();
    while let Some(c) = it.next() {
        match c {
            b'\n' => {
                if started {
                    items.push(std::mem::take(&mut item));
                    started = false;
                }
            }
            b' ' | b'\t' if !whole_lines => {
                if started {
                    items.push(std::mem::take(&mut item));
                    started = false;
                }
            }
            b' ' | b'\t' if !started => {}
            b'\'' | b'"' => {
                started = true;
                loop {
                    match it.next() {
                        Some(q) if q == c => break,
                        Some(b'\n') | None => {
                            let key = if c == b'\'' {
                                "unmatched_single"
                            } else {
                                "unmatched_double"
                            };
                            return (items, Some(key));
                        }
                        Some(other) => item.push(other),
                    }
                }
            }
            b'\\' => {
                started = true;
                if let Some(other) = it.next() {
                    item.push(other);
                }
            }
            other => {
                started = true;
                item.push(other);
            }
        }
    }
    if started {
        items.push(item);
    }
    (items, None)
}

/// `od`'s columns for one line of input.
fn od_columns(chunk: &[u8], format: &str) -> String {
    let mut out = String::new();
    match format {
        "c" => {
            for b in chunk {
                let shown = match b {
                    0 => "\\0".to_owned(),
                    7 => "\\a".to_owned(),
                    8 => "\\b".to_owned(),
                    9 => "\\t".to_owned(),
                    10 => "\\n".to_owned(),
                    11 => "\\v".to_owned(),
                    12 => "\\f".to_owned(),
                    13 => "\\r".to_owned(),
                    0x20..=0x7e => char::from(*b).to_string(),
                    _ => format!("{b:03o}"),
                };
                out.push_str(&format!(" {shown:>3}"));
            }
        }
        "x1" => chunk
            .iter()
            .for_each(|b| out.push_str(&format!(" {b:02x}"))),
        "o1" => chunk
            .iter()
            .for_each(|b| out.push_str(&format!(" {b:03o}"))),
        _ => {
            for pair in chunk.chunks(2) {
                let low = u16::from(pair.first().copied().unwrap_or(0));
                let high = u16::from(pair.get(1).copied().unwrap_or(0));
                let word = low | (high << 8);
                if format == "x2" {
                    out.push_str(&format!(" {word:04x}"));
                } else {
                    out.push_str(&format!(" {word:06o}"));
                }
            }
        }
    }
    out
}

/// A dump of 16 bytes a line, repeated lines folded into `*` unless `all`.
fn dump(data: &[u8], all: bool, line: &dyn Fn(usize, &[u8]) -> String, out: &mut Vec<u8>) {
    let mut previous: Option<&[u8]> = None;
    let mut folded = false;
    for (i, chunk) in data.chunks(16).enumerate() {
        if !all && chunk.len() == 16 && previous == Some(chunk) {
            if !folded {
                out.extend_from_slice(b"*\n");
                folded = true;
            }
            continue;
        }
        folded = false;
        previous = Some(chunk);
        out.extend_from_slice(line(i * 16, chunk).as_bytes());
    }
}

/// Whether the words of an alias are words and nothing else: no quoting, operator,
/// expansion or pattern.
fn plain_alias(value: &str) -> bool {
    !value
        .chars()
        .any(|c| ";&|<>()$`\"'\\*?[]{}~#!\n".contains(c))
}

fn literal(bytes: Vec<u8>, quoted: bool) -> Word {
    Word {
        parts: vec![Part::Lit {
            bytes: bytes.clone(),
            quoted,
        }],
        raw: bytes,
    }
}

impl ShellEngine {
    // ---------------------------------------------------------------------------------------
    // Aliases
    // ---------------------------------------------------------------------------------------

    /// The aliases this command sees. A shell reads a whole line before it runs it, so a
    /// line does not see what it defines itself; further lines and scripts do.
    fn alias_table(&self) -> &indexmap::IndexMap<String, String> {
        match &self.alias_view {
            Some(view) if self.depth == 0 => view,
            _ => &self.aliases,
        }
    }

    /// The words of a simple command with an alias in the command's place replaced. A value
    /// that is more than words is handed to `eval`, with what followed.
    pub(super) fn expand_aliases<'w>(&self, words: &'w [Word]) -> Cow<'w, [Word]> {
        let table = self.alias_table();
        if table.is_empty() || !(self.interactive || self.alias_in_scripts()) {
            return Cow::Borrowed(words);
        }
        let mut words = Cow::Borrowed(words);
        let mut seen: Vec<String> = Vec::new();
        // Where the next word that may be an alias stands: further on after a value that
        // ends in a blank.
        let mut at = 0usize;
        while seen.len() < MAX_ALIAS_STEPS {
            let Some(name) = words.get(at).and_then(Word::plain) else {
                break;
            };
            let name = String::from_utf8_lossy(name).into_owned();
            let Some(value) = table.get(&name).filter(|_| !seen.contains(&name)) else {
                break;
            };
            if !self.ctx.meter.work(64 + value.len() as u64) || !self.ctx.meter.build(value.len()) {
                break;
            }
            seen.push(name);
            let next_too = value.ends_with([' ', '\t']);
            let new: Vec<Word> = if plain_alias(value) {
                value
                    .split_ascii_whitespace()
                    .map(|w| literal(octets::encode(w).into_owned(), false))
                    .collect()
            } else if at == 0 {
                seen.clear();
                seen.resize(MAX_ALIAS_STEPS, String::new());
                vec![
                    literal(b"eval".to_vec(), false),
                    literal(octets::encode(value).into_owned(), true),
                ]
            } else {
                break;
            };
            let added = new.len();
            words.to_mut().splice(at..=at, new);
            // The first word of the value may be an alias of its own.
            if next_too && added > 0 && words.get(at).and_then(Word::plain).is_some() {
                let first_is_alias = words
                    .get(at)
                    .and_then(Word::plain)
                    .map(String::from_utf8_lossy)
                    .is_some_and(|w| {
                        table.contains_key(w.as_ref()) && !seen.iter().any(|s| *s == w)
                    });
                if !first_is_alias {
                    at += added;
                }
            }
        }
        words
    }

    fn alias_in_scripts(&self) -> bool {
        self.d
            .option("alias", "in_scripts")
            .and_then(Json::as_bool)
            .unwrap_or(true)
    }

    fn say_alias(&self, o: &mut Outcome, name: &str, value: &str) {
        let extra = x([
            ("name", Value::from(name.to_owned())),
            ("value", Value::from(value.to_owned())),
            ("quoted", Value::from(value.replace('\'', r"'\''"))),
        ]);
        self.say(o, "alias", "line", extra, 0, true, false);
    }

    pub(super) fn b_alias(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let args: Vec<&String> = args.iter().filter(|a| *a != "-p" && *a != "--").collect();
        if args.is_empty() {
            let held: usize = self.aliases.iter().map(|(k, v)| k.len() + v.len()).sum();
            if self.ctx.meter.work(64 + held as u64 / 16) && self.ctx.meter.build(held) {
                let mut all: Vec<(String, String)> = self
                    .aliases
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                all.sort();
                for (k, v) in all {
                    self.say_alias(&mut o, &k, &v);
                }
            }
            return o;
        }
        let mut status = 0;
        for a in args {
            match a.split_once('=') {
                Some((k, v)) if !k.is_empty() => {
                    let held: usize = self.aliases.iter().map(|(k, v)| k.len() + v.len()).sum();
                    let room = self.ctx.limits.max_variable_memory;
                    if self.aliases.len() >= self.ctx.limits.max_functions
                        || held.saturating_add(a.len()) > room
                    {
                        self.ctx.emit(ShellEvent::Anomaly {
                            kind: "alias_limit".into(),
                            detail: name.to_owned(),
                        });
                        status = 1;
                        continue;
                    }
                    if !self.ctx.meter.work(64 + held as u64 / 16) {
                        break;
                    }
                    std::sync::Arc::make_mut(&mut self.aliases).insert(k.to_owned(), v.to_owned());
                }
                _ => match self.aliases.get(a.as_str()).cloned() {
                    Some(v) => self.say_alias(&mut o, a, &v),
                    None => {
                        let extra = x([("name", Value::from(a.clone()))]);
                        self.fail(&mut o, name, "not_found", extra, 1);
                        status = o.status;
                    }
                },
            }
        }
        o.status = status;
        o
    }

    pub(super) fn b_unalias(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        if args.is_empty() {
            self.fail(&mut o, name, "usage", BTreeMap::new(), 2);
            return o;
        }
        for a in args {
            if a == "-a" {
                std::sync::Arc::make_mut(&mut self.aliases).clear();
            } else if std::sync::Arc::make_mut(&mut self.aliases)
                .shift_remove(a.as_str())
                .is_none()
            {
                let extra = x([("name", Value::from(a.clone()))]);
                self.fail(&mut o, name, "not_found", extra, 1);
            }
        }
        o
    }

    // ---------------------------------------------------------------------------------------
    // umask and ulimit
    // ---------------------------------------------------------------------------------------

    pub(super) fn b_umask(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let mut symbolic = false;
        let mut operand = None;
        for a in args {
            match a.as_str() {
                "-S" => symbolic = true,
                "--" => {}
                s if s.starts_with('-') && s.len() > 1 => return self.bad_option(name, s),
                s => operand = Some(s),
            }
        }
        match operand {
            Some(spec) => {
                let octal = spec.bytes().all(|b| (b'0'..=b'7').contains(&b));
                let mask = if octal {
                    u32::from_str_radix(spec, 8).ok().filter(|m| *m <= 0o777)
                } else {
                    // Symbolic modes say what stays allowed.
                    apply_mode(spec, !self.umask & 0o777, 0, true).map(|m| !m & 0o777)
                };
                match mask {
                    Some(m) => self.umask = m,
                    None => {
                        let extra = x([("arg", Value::from(spec.to_owned()))]);
                        self.fail(&mut o, name, "invalid", extra, 2);
                    }
                }
            }
            None if symbolic => {
                let class = |shift: u32| {
                    let allowed = !self.umask >> shift;
                    let mut s = String::new();
                    for (bit, c) in [(4, 'r'), (2, 'w'), (1, 'x')] {
                        if allowed & bit != 0 {
                            s.push(c);
                        }
                    }
                    Value::from(s)
                };
                let extra = x([("u", class(6)), ("g", class(3)), ("o", class(0))]);
                self.say(&mut o, name, "symbolic", extra, 0, true, false);
            }
            None => {
                let extra = x([("mask", Value::from(format!("{:04o}", self.umask)))]);
                self.say(&mut o, name, "value", extra, 0, true, false);
            }
        }
        o
    }

    /// What `ulimit -<flag>` says: what was set in this shell, else the dialect's.
    fn limit_of(&self, flag: char) -> Option<String> {
        self.ulimits.get(&flag).cloned().or_else(|| {
            self.d
                .option("ulimit", "values")?
                .get(flag.to_string())
                .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
        })
    }

    pub(super) fn b_ulimit(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let mut flags = Vec::new();
        let mut all = false;
        let mut value = None;
        for a in args.iter().take(64) {
            match a.strip_prefix('-') {
                Some(letters) if !letters.is_empty() => {
                    for c in letters.chars().take(32) {
                        match c {
                            'a' => all = true,
                            'H' | 'S' => {}
                            c => flags.push(c),
                        }
                    }
                }
                _ => value = Some(a.as_str()),
            }
        }
        if all {
            let table = self
                .d
                .option("ulimit", "values")
                .and_then(Json::as_object)
                .cloned()
                .unwrap_or_default();
            let mut v = BTreeMap::new();
            for (k, _) in table {
                if let Some(c) = k.chars().next()
                    && let Some(now) = self.limit_of(c)
                {
                    v.insert(k, now);
                }
            }
            let extra = x([("v", Value::from(v))]);
            self.say(&mut o, name, "all", extra, 0, true, false);
            return o;
        }
        if flags.is_empty() {
            flags.push('f');
        }
        for flag in flags {
            let Some(current) = self.limit_of(flag) else {
                return self.bad_option(name, &format!("-{flag}"));
            };
            match value {
                None => {
                    o.stdout.extend_from_slice(current.as_bytes());
                    o.stdout.push(b'\n');
                }
                Some(new) => {
                    let number = |s: &str| {
                        if s == "unlimited" {
                            Some(u64::MAX)
                        } else {
                            s.parse::<u64>().ok()
                        }
                    };
                    let Some(n) = number(new) else {
                        let extra = x([("arg", Value::from(new.to_owned()))]);
                        self.fail(&mut o, name, "invalid_number", extra, 2);
                        return o;
                    };
                    // Root may raise a limit up to the dialect's ceiling; others only lower
                    // it.
                    let ceiling = self
                        .d
                        .option("ulimit", "max")
                        .and_then(|m| m.get(flag.to_string()))
                        .and_then(Json::as_u64)
                        .unwrap_or(u64::MAX);
                    let refused = n > ceiling
                        || (self.user.uid != 0 && number(&current).is_some_and(|c| n > c));
                    if refused {
                        self.fail(&mut o, name, "not_permitted", BTreeMap::new(), 2);
                        return o;
                    }
                    self.ulimits.insert(flag, new.to_owned());
                }
            }
        }
        o
    }

    // ---------------------------------------------------------------------------------------
    // date
    // ---------------------------------------------------------------------------------------

    pub(super) fn b_date(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let mut utc = false;
        let mut format = None;
        for a in args {
            match a.as_str() {
                "-u" | "--utc" | "--universal" => utc = true,
                "-R" | "--rfc-email" => format = Some("%a, %d %b %Y %H:%M:%S %z".to_owned()),
                "-I" => format = Some("%Y-%m-%d".to_owned()),
                s if s.starts_with('+') => format = Some(s.get(1..).unwrap_or_default().to_owned()),
                s => return self.bad_option(name, s),
            }
        }
        let format = match format {
            Some(f) => f,
            None => match self.d.option("date", "format").and_then(Json::as_str) {
                Some(f) => f.to_owned(),
                None => {
                    o.missing = Some(MissReason::MissingText {
                        key: "date.format".into(),
                    });
                    return o;
                }
            },
        };
        if !self.ctx.meter.work(64 + format.len() as u64)
            || !self.ctx.meter.build(format.len().saturating_mul(16))
        {
            return o;
        }
        utc |= self.vars.get("TZ").is_some_and(|tz| tz.starts_with("UTC"));
        let offset = if utc {
            0
        } else {
            self.facts
                .get("tz_offset")
                .and_then(Json::as_i64)
                .unwrap_or(0)
        };
        let zone = match self.facts.get("tz_name").and_then(Json::as_str) {
            Some(z) if !utc => z.to_owned(),
            _ => "UTC".to_owned(),
        };
        let line = timefmt::strftime(
            self.ctx.now_secs(),
            &format,
            offset,
            &zone,
            &self.d.dialect.locale,
        );
        o.stdout = octets::encode(&line).into_owned();
        o.stdout.push(b'\n');
        o
    }

    // ---------------------------------------------------------------------------------------
    // Digests and dumps
    // ---------------------------------------------------------------------------------------

    /// The bytes of one operand, or of standard input for `-`; a failure is said.
    fn operand(
        &mut self,
        cmd: &str,
        file: &str,
        stdin: &mut Option<Vec<u8>>,
        o: &mut Outcome,
    ) -> Option<Vec<u8>> {
        if file == "-" {
            return Some(stdin.take().unwrap_or_default());
        }
        match self.read_file(file) {
            Ok(d) => Some(d),
            Err(e) => {
                self.fail_path(o, cmd, e.key(), file, 1);
                None
            }
        }
    }

    pub(super) fn b_digest(
        &mut self,
        imp: &str,
        name: &str,
        args: &[String],
        mut stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let mut o = Outcome::default();
        let mut files = Vec::new();
        let mut binary = false;
        for a in args {
            match a.as_str() {
                "-b" | "--binary" => binary = true,
                "-t" | "--text" | "--" => {}
                s if s.starts_with('-') && s.len() > 1 => return self.bad_option(name, s),
                s => files.push(s.to_owned()),
            }
        }
        if files.is_empty() {
            files.push("-".to_owned());
        }
        let mut status = 0;
        let mut measured = match self.measured.take() {
            Some(Measured::Digest(d)) => Some(d),
            _ => None,
        };
        for f in files {
            let digest = match measured.take() {
                Some(d) => d,
                None => {
                    let Some(data) = self.operand(name, &f, &mut stdin, &mut o) else {
                        status = o.status;
                        if self.exhausted() {
                            break;
                        }
                        continue;
                    };
                    if !self.ctx.meter.work(64 + data.len() as u64 / 8) {
                        break;
                    }
                    match imp {
                        "md5sum" => hex_line(&Md5::digest(&data)),
                        "sha1sum" => hex_line(&Sha1::digest(&data)),
                        _ => hex_line(&Sha256::digest(&data)),
                    }
                }
            };
            let mark = if binary { '*' } else { ' ' };
            o.stdout
                .extend_from_slice(format!("{digest} {mark}").as_bytes());
            o.stdout.extend_from_slice(&octets::encode(&f));
            o.stdout.push(b'\n');
        }
        o.status = status;
        o
    }

    /// `od` and `hexdump -C`.
    pub(super) fn b_od(
        &mut self,
        imp: &str,
        name: &str,
        args: &[String],
        mut stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let mut o = Outcome::default();
        let (mut canonical, mut all) = (false, false);
        let (mut format, mut base) = ("o2".to_owned(), 'o');
        let (mut skip, mut count) = (0u64, None);
        let mut files = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let Some(flag) = a.strip_prefix('-').filter(|f| !f.is_empty()) else {
                files.push(a.clone());
                continue;
            };
            let mut chars = flag.chars();
            let letter = chars.next().unwrap_or_default();
            let rest = chars.as_str();
            let mut value = || {
                if rest.is_empty() {
                    it.next().cloned()
                } else {
                    Some(rest.to_owned())
                }
            };
            let hexdump = imp == "hexdump";
            match letter {
                'C' if hexdump => canonical = true,
                'v' => all = true,
                'n' if hexdump => count = value().and_then(|v| dd_number(&v)),
                's' if hexdump => skip = value().and_then(|v| dd_number(&v)).unwrap_or(0),
                'N' if !hexdump => count = value().and_then(|v| dd_number(&v)),
                'j' if !hexdump => skip = value().and_then(|v| dd_number(&v)).unwrap_or(0),
                'A' if !hexdump => match value().as_deref() {
                    Some(b @ ("o" | "d" | "x" | "n")) => base = b.chars().next().unwrap_or('o'),
                    _ => return self.bad_option(name, a),
                },
                't' if !hexdump => match value().as_deref() {
                    Some(t @ ("x1" | "x2" | "o1" | "o2" | "c")) => t.clone_into(&mut format),
                    Some("x1z") | None | Some(_) => return self.bad_option(name, a),
                },
                'c' if !hexdump && rest.is_empty() => "c".clone_into(&mut format),
                'x' if !hexdump && rest.is_empty() => "x2".clone_into(&mut format),
                'b' if !hexdump && rest.is_empty() => "o1".clone_into(&mut format),
                _ => return self.bad_option(name, a),
            }
        }
        if imp == "hexdump" && !canonical {
            return self.bad_option(name, "");
        }
        if files.is_empty() {
            files.push("-".to_owned());
        }
        let mut data = Vec::new();
        let max = self.ctx.limits.max_file_bytes;
        for f in files {
            if let Some(d) = self.operand(name, &f, &mut stdin, &mut o) {
                data.extend(d);
                data.truncate(max);
            }
        }
        let start = usize::try_from(skip).unwrap_or(usize::MAX).min(data.len());
        let mut end = data.len();
        if let Some(c) = count {
            end = end.min(start.saturating_add(usize::try_from(c).unwrap_or(usize::MAX)));
        }
        let data = data.get(start..end).unwrap_or_default();
        // A line of 16 bytes comes out as at most 80.
        if !self.ctx.meter.work(64 + data.len() as u64)
            || !self.ctx.meter.build(data.len().saturating_mul(5))
        {
            return o;
        }
        let offset = |at: usize| {
            let at = at.saturating_add(start);
            match base {
                'x' => format!("{at:06x}"),
                'd' => format!("{at:07}"),
                'o' => format!("{at:07o}"),
                _ => String::new(),
            }
        };
        if canonical {
            let line = |at: usize, chunk: &[u8]| {
                let mut hex = String::new();
                for i in 0..16 {
                    if i == 8 {
                        hex.push(' ');
                    }
                    match chunk.get(i) {
                        Some(b) => hex.push_str(&format!(" {b:02x}")),
                        None => hex.push_str("   "),
                    }
                }
                let shown: String = chunk
                    .iter()
                    .map(|b| match b {
                        0x20..=0x7e => char::from(*b),
                        _ => '.',
                    })
                    .collect();
                format!("{:08x} {hex}  |{shown}|\n", at.saturating_add(start))
            };
            dump(data, all, &line, &mut o.stdout);
            if !data.is_empty() {
                o.stdout.extend_from_slice(
                    format!("{:08x}\n", start.saturating_add(data.len())).as_bytes(),
                );
            }
        } else {
            let line =
                |at: usize, chunk: &[u8]| format!("{}{}\n", offset(at), od_columns(chunk, &format));
            dump(data, all, &line, &mut o.stdout);
            if base != 'n' {
                o.stdout
                    .extend_from_slice(format!("{}\n", offset(data.len())).as_bytes());
            }
        }
        o
    }

    // ---------------------------------------------------------------------------------------
    // tee and dd
    // ---------------------------------------------------------------------------------------

    pub(super) fn b_tee(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let mut o = Outcome::default();
        let mut append = false;
        let mut files = Vec::new();
        for a in args {
            match a.as_str() {
                "-a" | "--append" => append = true,
                "-i" | "--ignore-interrupts" | "--" | "-" => {}
                "-ai" | "-ia" => append = true,
                s if s.starts_with('-') => return self.bad_option(name, s),
                s => files.push(s.to_owned()),
            }
        }
        let data = stdin.unwrap_or_default();
        if !self.ctx.meter.build(data.len()) {
            return o;
        }
        o.stdout.clone_from(&data);
        let mut status = 0;
        for f in files {
            // Every file costs the line what is written to it.
            if !self.ctx.meter.work(64 + data.len() as u64 / 8) {
                break;
            }
            match f.as_str() {
                "/dev/null" | "/dev/tty" => {}
                "/dev/stdout" | "/dev/fd/1" => o.stdout.extend_from_slice(&data),
                "/dev/stderr" | "/dev/fd/2" => o.stderr.extend_from_slice(&data),
                _ => {
                    // What does not fit is left out, as on a full disk.
                    let max = self.ctx.limits.max_file_bytes;
                    let part = data.get(..max).unwrap_or(&data);
                    let written = self
                        .write_file(&f, part, append, WriteCause::Builtin)
                        .and_then(|_| {
                            (part.len() == data.len())
                                .then_some(())
                                .ok_or(FsError::NoSpace)
                        });
                    if let Err(e) = written {
                        self.fail_path(&mut o, name, e.key(), &f, 1);
                        status = o.status;
                    }
                }
            }
        }
        o.status = status;
        o
    }

    /// The bytes `dd` reads: `count` blocks of them for the endless devices.
    fn dd_input(
        &mut self,
        name: &str,
        dd: &Dd<'_>,
        stdin: Option<Vec<u8>>,
    ) -> Result<(Vec<u8>, bool), FsError> {
        let max = self.ctx.limits.max_file_bytes;
        let wanted = dd
            .count
            .map(|c| usize::try_from(c.saturating_mul(dd.ibs)).unwrap_or(usize::MAX));
        let Some(path) = dd.input else {
            return Ok((stdin.unwrap_or_default(), false));
        };
        match path {
            "/dev/zero" | "/dev/urandom" | "/dev/random" => {
                // Without a count it goes on until there is no room.
                let n = wanted.unwrap_or(usize::MAX).min(max);
                let full = wanted.is_none_or(|w| w > max);
                if !self.ctx.meter.build(n) || !self.ctx.meter.work(n as u64 / 64) {
                    return Err(FsError::TooLarge);
                }
                let mut data = vec![0u8; n];
                if path != "/dev/zero" {
                    for chunk in data.chunks_mut(32) {
                        let random: [u8; 32] = rsh_base::random_array(self.ctx.env.as_ref());
                        for (to, from) in chunk.iter_mut().zip(random) {
                            *to = from;
                        }
                    }
                }
                // Skipping an endless device changes nothing.
                Ok((data, full))
            }
            "/dev/null" => Ok((Vec::new(), false)),
            // The program that is reading: `dd` itself.
            "/proc/self/exe" if self.path(path).and_then(|p| self.fs.stat(&p)).is_err() => {
                let own = self.find_in_path(name).ok_or(FsError::NotFound)?;
                Ok((self.read_file(&own)?, false))
            }
            _ => Ok((self.read_file(path)?, false)),
        }
    }

    pub(super) fn b_dd(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let mut o = Outcome::default();
        let mut dd = Dd {
            ibs: 512,
            obs: 512,
            ..Dd::default()
        };
        let mut bs = None;
        for a in args {
            let Some((key, value)) = a.split_once('=') else {
                let extra = x([("arg", Value::from(a.clone()))]);
                self.fail(&mut o, name, "unrecognized", extra, 1);
                return o;
            };
            match key {
                "if" => dd.input = Some(value),
                "of" => dd.output = Some(value),
                "bs" | "ibs" | "obs" | "count" | "skip" | "seek" => {
                    let zero_ok = matches!(key, "count" | "skip" | "seek");
                    let Some(n) = dd_number(value).filter(|n| zero_ok || *n > 0) else {
                        let extra = x([("arg", Value::from(value.to_owned()))]);
                        self.fail(&mut o, name, "invalid_number", extra, 1);
                        return o;
                    };
                    match key {
                        "bs" => bs = Some(n),
                        "ibs" => dd.ibs = n,
                        "obs" => dd.obs = n,
                        "count" => dd.count = Some(n),
                        "skip" => dd.skip = n,
                        _ => dd.seek = n,
                    }
                }
                "conv" => {
                    for c in value.split(',') {
                        match c {
                            "notrunc" => dd.notrunc = true,
                            "sync" => dd.sync = true,
                            "noerror" | "fsync" | "fdatasync" => {}
                            other => {
                                let extra = x([("arg", Value::from(other.to_owned()))]);
                                self.fail(&mut o, name, "invalid_conversion", extra, 1);
                                // One that a real `dd` has is a miss.
                                if DD_CONVERSIONS_NOT_BUILT_IN.contains(&other) {
                                    o.missing = Some(MissReason::UnsupportedArguments);
                                }
                                return o;
                            }
                        }
                    }
                }
                "status" => {
                    dd.quiet = value == "none";
                    dd.no_transfer = value == "noxfer";
                }
                "iflag" | "oflag" => {}
                _ => {
                    let extra = x([("arg", Value::from(a.clone()))]);
                    self.fail(&mut o, name, "unrecognized", extra, 1);
                    return o;
                }
            }
        }
        if let Some(n) = bs {
            dd.ibs = n;
            dd.obs = n;
        }
        let max = self.ctx.limits.max_file_bytes;
        let device = matches!(dd.input, Some("/dev/zero" | "/dev/urandom" | "/dev/random"));
        let (data, mut full) = match self.dd_input(name, &dd, stdin) {
            Ok(d) => d,
            Err(e) => {
                self.fail_path(&mut o, name, e.key(), dd.input.unwrap_or_default(), 1);
                return o;
            }
        };
        let at = |n: u64, size: u64| usize::try_from(n.saturating_mul(size)).unwrap_or(usize::MAX);
        let from = if device {
            0
        } else {
            at(dd.skip, dd.ibs).min(data.len())
        };
        let to = dd.count.map_or(data.len(), |c| {
            from.saturating_add(at(c, dd.ibs)).min(data.len())
        });
        let mut chunk = data.get(from..to).unwrap_or_default().to_vec();
        let blocks = |len: usize, size: u64| {
            let len = len as u64;
            (len / size, u64::from(!len.is_multiple_of(size)))
        };
        let read = blocks(chunk.len(), dd.ibs);
        if dd.sync && read.1 > 0 {
            let padded = at(read.0 + read.1, dd.ibs);
            chunk.resize(padded.min(max), 0);
        }
        if !self.ctx.meter.build(chunk.len()) || !self.ctx.meter.work(64 + chunk.len() as u64 / 64)
        {
            return o;
        }
        let written = blocks(chunk.len(), dd.obs);
        let bytes = chunk.len();
        match dd.output {
            None | Some("/dev/stdout" | "/dev/fd/1") => o.stdout = chunk,
            Some("/dev/null") => {}
            Some("/dev/stderr" | "/dev/fd/2") => o.stderr = chunk,
            Some(path) => {
                let seek = at(dd.seek, dd.obs);
                let end = seek.saturating_add(chunk.len());
                if end > max {
                    full = true;
                } else {
                    // What the file holds and keeps: all of it with `notrunc`, else what is
                    // before the place written to.
                    let old = if dd.notrunc || seek > 0 {
                        match self.path(path).and_then(|p| {
                            if !self.pay_read(&p) {
                                return Err(FsError::TooLarge);
                            }
                            self.fs.read(&p, max)
                        }) {
                            Ok(d) => d,
                            Err(FsError::NotFound) => Vec::new(),
                            Err(e) => {
                                self.fail_path(&mut o, name, e.key(), path, 1);
                                return o;
                            }
                        }
                    } else {
                        Vec::new()
                    };
                    let mut new = old.get(..seek.min(old.len())).unwrap_or_default().to_vec();
                    new.resize(seek, 0);
                    new.append(&mut chunk);
                    if dd.notrunc {
                        new.extend_from_slice(old.get(new.len()..).unwrap_or_default());
                    }
                    if let Err(e) = self.write_file(path, &new, false, WriteCause::Builtin) {
                        self.fail_path(&mut o, name, e.key(), path, 1);
                        return o;
                    }
                }
            }
        }
        if full {
            let extra = x([("path", Value::from(dd.output.unwrap_or("-").to_owned()))]);
            self.fail(&mut o, name, "no_space", extra, 1);
        }
        if !dd.quiet {
            self.dd_report(&mut o, name, &dd, read, written, bytes);
        }
        o
    }

    /// The records and the transfer line of `dd`.
    fn dd_report(
        &mut self,
        o: &mut Outcome,
        name: &str,
        dd: &Dd<'_>,
        read: (u64, u64),
        written: (u64, u64),
        bytes: usize,
    ) {
        let status = o.status;
        let records = x([
            ("in_full", Value::from(read.0)),
            ("in_partial", Value::from(read.1)),
            ("out_full", Value::from(written.0)),
            ("out_partial", Value::from(written.1)),
        ]);
        self.say(o, name, "records", records, status, true, true);
        if !dd.no_transfer {
            // How long a copy takes is the machine's: its speed comes from the dialect.
            match self
                .d
                .option("dd", "bytes_per_second")
                .and_then(Json::as_u64)
                .filter(|b| *b > 0)
            {
                Some(speed) => {
                    let jitter = u64::from_le_bytes(rsh_base::random_array(self.ctx.env.as_ref()));
                    let micros = ((bytes as u64).saturating_mul(1_000_000) / speed)
                        .saturating_add(20 + jitter % 100);
                    let seconds = micros as f64 / 1_000_000.0;
                    let n = bytes as f64;
                    let rate = n / seconds;
                    let si = |v: f64| human_gnu(v, 1000.0, ["kB", "MB", "GB", "TB"]);
                    let extra = x([
                        ("bytes", Value::from(bytes as u64)),
                        ("si", Value::from(si(n))),
                        (
                            "iec",
                            Value::from(human_gnu(n, 1024.0, ["KiB", "MiB", "GiB", "TiB"])),
                        ),
                        ("short", Value::from(human_busybox(n))),
                        ("seconds", Value::from(general(seconds))),
                        ("seconds_fixed", Value::from(format!("{seconds:.6}"))),
                        ("rate", Value::from(si(rate))),
                        ("rate_short", Value::from(human_busybox(rate))),
                    ]);
                    self.say(o, name, "summary", extra, status, true, true);
                }
                None => {
                    if o.missing.is_none() {
                        o.missing = Some(MissReason::MissingText {
                            key: "dd.bytes_per_second".into(),
                        });
                    }
                }
            }
        }
        o.status = status;
    }

    // ---------------------------------------------------------------------------------------
    // xargs
    // ---------------------------------------------------------------------------------------

    pub(super) async fn b_xargs(
        &mut self,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut o = Outcome::default();
        let (mut per, mut replace, mut delimiter) = (None, None, None);
        let (mut skip_empty, mut trace) = (false, false);
        let mut rest = argv.get(1..).unwrap_or_default();
        while let Some((a, tail)) = rest.split_first() {
            let a = octets::decode(a);
            if a == "--" {
                rest = tail;
                break;
            }
            let Some(flag) = a.strip_prefix('-').filter(|f| !f.is_empty()) else {
                break;
            };
            rest = tail;
            let mut chars = flag.chars();
            let letter = chars.next().unwrap_or_default();
            let attached = chars.as_str().to_owned();
            let mut value = || {
                if !attached.is_empty() {
                    return Some(attached.clone());
                }
                let (v, tail) = rest.split_first()?;
                rest = tail;
                Some(octets::decode(v))
            };
            match letter {
                '0' if attached.is_empty() => delimiter = Some(0),
                'r' if attached.is_empty() => skip_empty = true,
                't' if attached.is_empty() => trace = true,
                'n' => match value()
                    .and_then(|v| v.parse::<usize>().ok())
                    .filter(|n| *n > 0)
                {
                    Some(n) => per = Some(n),
                    None => return self.bad_option(name, &a),
                },
                'I' => match value().filter(|v| !v.is_empty()) {
                    Some(v) => replace = Some(octets::encode(&v).into_owned()),
                    None => return self.bad_option(name, &a),
                },
                'i' => {
                    replace = Some(if attached.is_empty() {
                        b"{}".to_vec()
                    } else {
                        octets::encode(&attached).into_owned()
                    });
                }
                'd' => match value().map(|v| (v.len(), v)) {
                    Some((1, v)) => delimiter = v.bytes().next(),
                    Some((2, v)) if v == r"\n" => delimiter = Some(b'\n'),
                    Some((2, v)) if v == r"\0" => delimiter = Some(0),
                    _ => return self.bad_option(name, &a),
                },
                _ => return self.bad_option(name, &a),
            }
        }
        let mut command: Vec<Vec<u8>> = rest.to_vec();
        if command.is_empty() {
            command.push(b"echo".to_vec());
        }
        let data = stdin.unwrap_or_default();
        if !self.ctx.meter.work(64 + data.len() as u64 / 4)
            || !self.ctx.meter.build(data.len().saturating_mul(2))
        {
            return o;
        }
        let (items, open) = xargs_items(&data, delimiter, replace.is_some() && delimiter.is_none());
        // Which words each command gets.
        let mut batches: Vec<Vec<Vec<u8>>> = Vec::new();
        if let Some(mark) = &replace {
            for item in items {
                let mut words = Vec::with_capacity(command.len());
                for word in &command {
                    let made = replaced(word, mark, &item);
                    if !self.ctx.meter.build(made.len()) {
                        return o;
                    }
                    words.push(made);
                }
                batches.push(words);
                if batches.len() > self.ctx.limits.max_script_commands {
                    break;
                }
            }
        } else {
            let most = per.unwrap_or(XARGS_ARGS).min(XARGS_ARGS);
            let mut words = command.clone();
            let (mut n, mut size) = (0, 0);
            for item in items {
                if n >= most || (n > 0 && size + item.len() > XARGS_BYTES) {
                    batches.push(std::mem::replace(&mut words, command.clone()));
                    (n, size) = (0, 0);
                }
                n += 1;
                size += item.len() + 1;
                words.push(item);
            }
            // With nothing read the command runs once, unless `-r`.
            if n > 0 || (batches.is_empty() && !skip_empty && open.is_none()) {
                batches.push(words);
            }
        }
        let mut status = 0;
        let max = self.output_bound();
        for words in batches {
            if self.stopped() || !self.spend() {
                break;
            }
            self.ctx.meter.give_turn().await;
            let first = words.first().map(|w| octets::decode(w)).unwrap_or_default();
            if !self.runs(&first) {
                let extra = x([("name", Value::from(first))]);
                self.fail(&mut o, name, "not_found", extra, 127);
                status = 127;
                break;
            }
            if trace {
                o.stderr.extend(words.join(&b' '));
                o.stderr.push(b'\n');
            }
            let r = Box::pin(self.dispatch(words, Some(Vec::new()), false, out, io)).await;
            if let Some(missing) = r.missing {
                o.missing = Some(missing);
            }
            o.delay_ms = o.delay_ms.saturating_add(r.delay_ms);
            for (from, to) in [(r.stdout, &mut o.stdout), (r.stderr, &mut o.stderr)] {
                let room = max.saturating_sub(to.len());
                if from.len() > room {
                    self.ctx.emit(ShellEvent::Anomaly {
                        kind: "output_truncated".to_owned(),
                        detail: format!("{max} bytes"),
                    });
                }
                to.extend_from_slice(from.get(..from.len().min(room)).unwrap_or_default());
            }
            match r.status {
                0 => {}
                255 => {
                    status = 124;
                    break;
                }
                126 | 127 => {
                    status = r.status;
                    break;
                }
                _ => status = 123,
            }
        }
        if let Some(key) = open {
            self.fail(&mut o, name, key, BTreeMap::new(), 1);
            status = o.status;
        }
        o.status = status;
        o
    }

    /// Whether `xargs` can run `name`: a command of the dialect, by name or in its place.
    fn runs(&self, name: &str) -> bool {
        match name.rsplit_once('/') {
            Some((dir, base)) => {
                self.d.dialect.bin_dirs.iter().any(|b| b == dir)
                    && self.d.dialect.commands.contains_key(base)
            }
            None => self.d.dialect.commands.contains_key(name),
        }
    }

    // ---------------------------------------------------------------------------------------
    // sed
    // ---------------------------------------------------------------------------------------

    pub(super) fn b_sed(
        &mut self,
        name: &str,
        args: &[String],
        mut stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let mut o = Outcome::default();
        let (mut quiet, mut extended) = (false, false);
        let mut in_place: Option<String> = None;
        let mut scripts = Vec::new();
        let mut operands = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "-n" | "--quiet" | "--silent" => quiet = true,
                "-E" | "-r" | "--regexp-extended" => extended = true,
                "-ne" => {
                    quiet = true;
                    scripts.extend(it.next().cloned());
                }
                "-e" | "--expression" => scripts.extend(it.next().cloned()),
                "-s" | "--separate" => {}
                "--" => operands.extend(it.by_ref().cloned()),
                s if s.starts_with("-i") => {
                    in_place = Some(s.get(2..).unwrap_or_default().to_owned());
                }
                s if s.starts_with("--in-place") => {
                    in_place = Some(s.get(11..).unwrap_or_default().to_owned());
                }
                s if s.starts_with('-') && s.len() > 1 => return self.bad_option(name, s),
                _ => operands.push(a.clone()),
            }
        }
        if scripts.is_empty() {
            if operands.is_empty() {
                self.fail(&mut o, name, "usage", BTreeMap::new(), 1);
                return o;
            }
            scripts.push(operands.remove(0));
        }
        let script = scripts.join("\n");
        let script = octets::encode(&script);
        if !self.ctx.meter.work(64 + script.len() as u64 * 8)
            || !self.ctx.meter.build(script.len().saturating_mul(64))
        {
            return o;
        }
        let parser = SedParser {
            s: &script,
            i: 0,
            extended,
        };
        let commands = match parser.parse() {
            Ok(c) => c,
            Err(e) => {
                let unimplemented = e.unimplemented();
                let extra = x([
                    ("pos", Value::from(e.at as u64)),
                    ("command", Value::from(e.command)),
                ]);
                self.fail(&mut o, name, e.key, extra, 1);
                // A real `sed` would have run it: the dialect's text stands in, as a miss.
                if unimplemented {
                    o.missing = Some(MissReason::UnsupportedArguments);
                }
                return o;
            }
        };
        if operands.is_empty() {
            operands.push("-".to_owned());
        }
        match in_place {
            None => {
                let mut data = Vec::new();
                let max = self.ctx.limits.max_file_bytes;
                for f in &operands {
                    if let Some(d) = self.operand(name, f, &mut stdin, &mut o) {
                        // A file that does not end its line does not run into the next.
                        if !data.is_empty() && !data.ends_with(b"\n") {
                            data.push(b'\n');
                        }
                        data.extend(d);
                        data.truncate(max);
                    }
                }
                let status = o.status;
                o.stdout = self.sed_run(&commands, &data, quiet);
                o.status = status;
            }
            Some(suffix) => {
                let mut status = 0;
                for f in &operands {
                    let Some(data) = self.operand(name, f, &mut stdin, &mut o) else {
                        status = o.status;
                        continue;
                    };
                    let new = self.sed_run(&commands, &data, quiet);
                    if self.exhausted() {
                        break;
                    }
                    let mut saved = Ok(());
                    if !suffix.is_empty() {
                        let copy = format!("{f}{suffix}");
                        saved = self
                            .write_file(&copy, &data, false, WriteCause::Copy)
                            .map(|_| ());
                    }
                    let saved =
                        saved.and_then(|()| self.write_file(f, &new, false, WriteCause::Builtin));
                    if let Err(e) = saved {
                        self.fail_path(&mut o, name, e.key(), f, 1);
                        status = o.status;
                    }
                }
                o.status = status;
            }
        }
        o
    }

    /// Runs a parsed script over `input`. What it builds is bounded like a file and charged
    /// to the line, and so is each match it tries.
    fn sed_run(&mut self, commands: &[SedCommand], input: &[u8], quiet: bool) -> Vec<u8> {
        let max = self.ctx.limits.max_file_bytes;
        let mut out = Vec::new();
        let mut open = vec![false; commands.len()];
        let count = text::line_count(input);
        let unended = !input.is_empty() && !input.ends_with(b"\n");
        let body = input.strip_suffix(b"\n").unwrap_or(input);
        let lines = body.split(|b| *b == b'\n').take(count);
        for (index, line) in lines.enumerate() {
            let number = index as u64 + 1;
            let last = index + 1 == count;
            if !self.ctx.meter.work(64 + commands.len() as u64 * 8) {
                break;
            }
            let mut space = line.to_vec();
            let mut after: Vec<&[u8]> = Vec::new();
            let (mut deleted, mut quit) = (false, false);
            let before = out.len();
            for (command, open) in commands.iter().zip(&mut open) {
                let hit = |address: &Address, space: &[u8]| match address {
                    Address::Line(n) => *n == number,
                    Address::Last => last,
                    Address::Matches(re, pattern) => {
                        self.ctx.meter.work(text::match_cost(pattern, space.len()))
                            && re.is_match(space)
                    }
                };
                let mut ends_range = false;
                let selected = match (&command.from, &command.to) {
                    (None, _) => true,
                    (Some(from), None) => hit(from, &space),
                    (Some(from), Some(to)) => {
                        if *open {
                            let end = match to {
                                Address::Line(n) => number >= *n,
                                other => hit(other, &space),
                            };
                            ends_range = end;
                            *open = !end;
                            true
                        } else if hit(from, &space) {
                            // A range that would end before it starts is one line.
                            let one = matches!(to, Address::Line(n) if *n <= number);
                            ends_range = one;
                            *open = !one;
                            true
                        } else {
                            false
                        }
                    }
                };
                if selected == command.negate {
                    continue;
                }
                match &command.op {
                    SedOp::Delete => {
                        deleted = true;
                        break;
                    }
                    SedOp::Print => {
                        out.extend_from_slice(&space);
                        out.push(b'\n');
                    }
                    SedOp::Quit => {
                        quit = true;
                        break;
                    }
                    SedOp::Number => out.extend_from_slice(format!("{number}\n").as_bytes()),
                    SedOp::Append(t) => after.push(t),
                    SedOp::Insert(t) => {
                        out.extend_from_slice(t);
                        out.push(b'\n');
                    }
                    SedOp::Change(t) => {
                        // Once for a range, where it ends.
                        if command.to.is_none() || command.negate || ends_range {
                            out.extend_from_slice(t);
                            out.push(b'\n');
                        }
                        deleted = true;
                        break;
                    }
                    SedOp::Substitute {
                        re,
                        pattern,
                        replacement,
                        global,
                        nth,
                        print,
                    } => {
                        if !self.ctx.meter.work(text::match_cost(pattern, space.len())) {
                            break;
                        }
                        let (new, changed) =
                            substitute(re, &space, replacement, *global, *nth, max);
                        if changed {
                            if !self.ctx.meter.build(new.len())
                                || !self.ctx.meter.work(new.len() as u64 / 16)
                            {
                                break;
                            }
                            space = new;
                            if *print {
                                out.extend_from_slice(&space);
                                out.push(b'\n');
                            }
                        }
                    }
                }
                if out.len() > max || self.exhausted() {
                    break;
                }
            }
            if !deleted && !quiet {
                out.extend_from_slice(&space);
                out.push(b'\n');
            }
            for t in after {
                out.extend_from_slice(t);
                out.push(b'\n');
            }
            // A last line without a newline stays without one.
            if last && unended && out.len() > before {
                out.pop();
            }
            if out.len() > max {
                out.truncate(max);
                self.ctx.emit(ShellEvent::Anomaly {
                    kind: "output_truncated".to_owned(),
                    detail: format!("{max} bytes"),
                });
                break;
            }
            if !self.ctx.meter.build(out.len() - before) || quit {
                break;
            }
        }
        out
    }
}

/// `word` with every `mark` in it replaced by `item`.
fn replaced(word: &[u8], mark: &[u8], item: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(word.len());
    let mut rest = word;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix(mark) {
            out.extend_from_slice(item);
            rest = after;
        } else {
            let (first, after) = rest.split_at(1);
            out.extend_from_slice(first);
            rest = after;
        }
        if out.len() > XARGS_BYTES {
            break;
        }
    }
    out
}

/// `s///` on one line: the new line and whether anything matched. Stops past `max` bytes.
fn substitute(
    re: &Regex,
    line: &[u8],
    replacement: &[Piece],
    global: bool,
    nth: u64,
    max: usize,
) -> (Vec<u8>, bool) {
    let first = nth.max(1);
    let mut out = Vec::new();
    let mut copied = 0usize;
    let mut changed = false;
    let mut seen = 0u64;
    for found in re.captures_iter(line) {
        seen += 1;
        if seen < first {
            continue;
        }
        let Some(all) = found.get(0) else { break };
        out.extend_from_slice(line.get(copied..all.start()).unwrap_or_default());
        for piece in replacement {
            match piece {
                Piece::Text(t) => out.extend_from_slice(t),
                Piece::Group(g) => {
                    out.extend_from_slice(found.get(*g).map_or(&[][..], |m| m.as_bytes()));
                }
            }
            if out.len() > max {
                break;
            }
        }
        copied = all.end();
        changed = true;
        if !global || out.len() > max {
            break;
        }
    }
    out.extend_from_slice(line.get(copied..).unwrap_or_default());
    out.truncate(max.saturating_add(1));
    (out, changed)
}
