//! `dd`, `tee`, `xargs`, `sed`, the digests, `umask`, `ulimit`, `alias`, `date`, `od` and
//! `hexdump`: what droppers use to look at files and to put them together.
//!
//! As everywhere, the words these say are the dialect's; only layouts that every
//! implementation shares (a digest line, a dump) are here. Everything reads and writes the
//! virtual filesystem, and each byte built is charged to the line.

use super::fs::ShellFs as _;
use std::borrow::Cow;
use std::collections::BTreeMap;

use md5::Md5;
use minijinja::value::Value;
use serde_json::Value as Json;
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};

use super::builtins::{apply_mode, x1};
use super::datearg;
use super::engine::{Outcome, ShellEngine};
use super::fs::FsError;
use super::input::Measured;
use super::octets;
use super::sed;
use super::syntax::{Part, Word};
use crate::engine::{Interaction, Response};
use crate::event::{MissReason, ShellEvent, WriteCause};
use crate::timefmt;

/// How many commands of `sed` one script may hold.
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
pub(super) fn dd_number(s: &str) -> Option<u64> {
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

/// Conversions of GNU or BusyBox `dd` that this one does not do.
const DD_CONVERSIONS_NOT_BUILT_IN: &[&str] = &[
    "ascii", "ebcdic", "ibm", "block", "unblock", "lcase", "ucase", "swab", "sparse", "excl",
    "nocreat",
];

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
        "x4" | "o4" | "u1" | "u2" | "u4" | "d1" | "d2" | "d4" => {
            let (size, width) = match format {
                "u1" => (1, 3),
                "d1" => (1, 4),
                "u2" => (2, 5),
                "d2" => (2, 6),
                "u4" => (4, 10),
                "o4" => (4, 11),
                "x4" => (4, 8),
                _ => (4, 11),
            };
            for group in chunk.chunks(size) {
                let mut word = [0u8; 4];
                for (to, from) in word.iter_mut().zip(group) {
                    *to = *from;
                }
                let n = u32::from_le_bytes(word);
                match format {
                    "x4" => out.push_str(&format!(" {n:0width$x}")),
                    "o4" => out.push_str(&format!(" {n:0width$o}")),
                    "d1" => {
                        let v = i8::from_le_bytes([word[0]]);
                        out.push_str(&format!(" {v:>width$}"));
                    }
                    "d2" => {
                        let v = i16::from_le_bytes([word[0], word[1]]);
                        out.push_str(&format!(" {v:>width$}"));
                    }
                    "d4" => {
                        let v = i32::from_le_bytes(word);
                        out.push_str(&format!(" {v:>width$}"));
                    }
                    _ => out.push_str(&format!(" {n:>width$}")),
                }
            }
        }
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

/// The hex digest of `data` as the checksum tool `imp` computes it.
fn digest_of(imp: &str, data: &[u8]) -> String {
    match imp {
        "md5sum" => hex_line(&Md5::digest(data)),
        "sha1sum" => hex_line(&Sha1::digest(data)),
        "sha224sum" => hex_line(&Sha224::digest(data)),
        "sha384sum" => hex_line(&Sha384::digest(data)),
        "sha512sum" => hex_line(&Sha512::digest(data)),
        _ => hex_line(&Sha256::digest(data)),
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
        let mut iso = None;
        let mut given: Option<String> = None;
        let mut reference: Option<String> = None;
        let mut set: Option<String> = None;
        let mut iter = args.iter();
        while let Some(a) = iter.next() {
            let (flag, attached) = match a.split_once('=') {
                Some((f, v)) if f.starts_with("--") => (f, Some(v.to_owned())),
                _ => match (a.get(..2), a.get(2..)) {
                    (Some(f @ ("-d" | "-r" | "-s")), Some(v)) if !v.is_empty() => {
                        (f, Some(v.to_owned()))
                    }
                    _ => (a.as_str(), None),
                },
            };
            let mut value = || attached.clone().or_else(|| iter.next().cloned());
            match flag {
                "-u" | "--utc" | "--universal" => utc = true,
                "-R" | "--rfc-email" | "--rfc-2822" => {
                    format = Some("%a, %d %b %Y %H:%M:%S %z".to_owned());
                }
                "-d" | "--date" => match value() {
                    Some(v) => given = Some(v),
                    None => return self.bad_option(name, a),
                },
                "-r" | "--reference" => match value() {
                    Some(v) => reference = Some(v),
                    None => return self.bad_option(name, a),
                },
                "-s" | "--set" => match value() {
                    Some(v) => set = Some(v),
                    None => return self.bad_option(name, a),
                },
                "--iso-8601" => iso = Some(attached.clone().unwrap_or_default()),
                "--rfc-3339" => {
                    format = Some(match attached.as_deref() {
                        Some("date") => "%Y-%m-%d".to_owned(),
                        Some("ns") => "%Y-%m-%d %H:%M:%S.%N%:z".to_owned(),
                        _ => "%Y-%m-%d %H:%M:%S%:z".to_owned(),
                    });
                }
                s if s.starts_with("-I") => iso = Some(s.get(2..).unwrap_or_default().to_owned()),
                s if s.starts_with('+') => format = Some(s.get(1..).unwrap_or_default().to_owned()),
                s => return self.bad_option(name, s),
            }
        }
        if let Some(what) = iso {
            format = Some(
                match what.as_str() {
                    "" | "date" => "%Y-%m-%d",
                    "hours" => "%Y-%m-%dT%H%:z",
                    "minutes" => "%Y-%m-%dT%H:%M%:z",
                    "seconds" => "%Y-%m-%dT%H:%M:%S%:z",
                    _ => "%Y-%m-%dT%H:%M:%S,%N%:z",
                }
                .to_owned(),
            );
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
        let now = self.ctx.now_secs().saturating_add(self.clock_shift);
        let forms = datearg::Forms {
            relative: self.d.option("date", "relative").and_then(Json::as_bool) != Some(false),
        };
        let mut when = now;
        if let Some(text) = &given {
            match datearg::parse(text, now, offset, forms) {
                Some(t) => when = t,
                None => {
                    self.fail(&mut o, name, "invalid_date", x1("arg", text.clone()), 1);
                    return o;
                }
            }
        }
        if let Some(file) = &reference {
            match self.path(file).and_then(|p| self.fs.stat(&p)) {
                Ok(m) => when = m.mtime,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), file, 1);
                    return o;
                }
            }
        }
        let mut refused = false;
        if let Some(text) = &set {
            match datearg::parse(text, now, offset, forms) {
                Some(t) => when = t,
                None => {
                    self.fail(&mut o, name, "invalid_date", x1("arg", text.clone()), 1);
                    return o;
                }
            }
            if self.user.uid == 0 {
                self.clock_shift = when.saturating_sub(self.ctx.now_secs());
            } else {
                self.fail(&mut o, name, "cannot_set", BTreeMap::new(), 1);
                refused = true;
            }
        }
        // Nanoseconds are not kept: digits that change with the second.
        let format = if format.contains("%N") {
            let nanos =
                (when.unsigned_abs().wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 20) % 1_000_000_000;
            format.replace("%N", &format!("{nanos:09}"))
        } else {
            format
        };
        let line = timefmt::strftime(when, &format, offset, &zone, &self.d.dialect.locale);
        let status = o.status;
        o.stdout = octets::encode(&line).into_owned();
        o.stdout.push(b'\n');
        o.status = if refused { status } else { 0 };
        o
    }

    // ---------------------------------------------------------------------------------------
    // Digests and dumps
    // ---------------------------------------------------------------------------------------

    /// The bytes of one operand, or of standard input for `-`; a failure is said.
    pub(super) fn operand(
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
        let (mut check, mut quiet, mut silent) = (false, false, false);
        for a in args {
            match a.as_str() {
                "-b" | "--binary" => binary = true,
                "-c" | "--check" => check = true,
                "--quiet" if check => quiet = true,
                "--status" | "-s" if check => silent = true,
                "-t" | "--text" | "--" => {}
                s if s.starts_with('-') && s.len() > 1 => return self.bad_option(name, s),
                s => files.push(s.to_owned()),
            }
        }
        if files.is_empty() {
            files.push("-".to_owned());
        }
        if check {
            return self.check_digests(imp, name, &files, stdin, quiet, silent);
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
                    digest_of(imp, &data)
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

    /// `md5sum -c` and its kin: every `HEX  name` line of each list is verified.
    fn check_digests(
        &mut self,
        imp: &str,
        name: &str,
        lists: &[String],
        mut stdin: Option<Vec<u8>>,
        quiet: bool,
        silent: bool,
    ) -> Outcome {
        let mut o = Outcome::default();
        let length = match imp {
            "md5sum" => 32,
            "sha1sum" => 40,
            "sha224sum" => 56,
            "sha384sum" => 96,
            "sha512sum" => 128,
            _ => 64,
        };
        let (mut failed, mut unread, mut malformed, mut checked) = (0u64, 0u64, 0u64, 0u64);
        for list in lists {
            let Some(data) = self.operand(name, list, &mut stdin, &mut o) else {
                return o;
            };
            for line in data.split(|b| *b == b'\n').take(10_000) {
                if line.is_empty() {
                    continue;
                }
                let entry = line
                    .get(..length)
                    .zip(line.get(length..))
                    .and_then(|(hex, rest)| {
                        let file = rest
                            .strip_prefix(b"  ")
                            .or_else(|| rest.strip_prefix(b" *"))?;
                        (hex.iter().all(u8::is_ascii_hexdigit) && !file.is_empty())
                            .then(|| (octets::decode(hex).to_ascii_lowercase(), file))
                    });
                let Some((want, file)) = entry else {
                    malformed += 1;
                    continue;
                };
                let file = octets::decode(file);
                checked += 1;
                let Ok(data) = self.read_file(&file) else {
                    unread += 1;
                    self.fail(&mut o, name, "no_such_file", x1("path", file.clone()), 1);
                    if !silent {
                        let mut x = x1("path", file);
                        x.insert("result", Value::from("FAILED open or read"));
                        self.say(&mut o, name, "checked", x, 1, true, false);
                    }
                    continue;
                };
                if !self.ctx.meter.work(64 + data.len() as u64 / 8) {
                    return o;
                }
                let got = digest_of(imp, &data);
                let ok = got == want;
                failed += u64::from(!ok);
                if !silent && !(quiet && ok) {
                    let mut x = x1("path", file);
                    x.insert("result", Value::from(if ok { "OK" } else { "FAILED" }));
                    self.say(&mut o, name, "checked", x, 0, true, false);
                }
            }
        }
        if checked == 0 {
            let list = lists.first().cloned().unwrap_or_default();
            self.say(&mut o, name, "no_lines", x1("path", list), 1, true, true);
        } else if !silent {
            for (count, key) in [
                (malformed, "bad_lines"),
                (unread, "unread_count"),
                (failed, "failed_count"),
            ] {
                if count > 0 {
                    self.say(&mut o, name, key, x1("count", count), 1, true, true);
                }
            }
        }
        o.status = i32::from(failed > 0 || unread > 0 || checked == 0);
        o
    }

    /// `od`.
    pub(super) fn b_od(
        &mut self,
        name: &str,
        args: &[String],
        mut stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let mut o = Outcome::default();
        let mut all = false;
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
            match letter {
                'v' => all = true,
                'N' => count = value().and_then(|v| dd_number(&v)),
                'j' => skip = value().and_then(|v| dd_number(&v)).unwrap_or(0),
                'A' => match value().as_deref() {
                    Some(b @ ("o" | "d" | "x" | "n")) => base = b.chars().next().unwrap_or('o'),
                    _ => return self.bad_option(name, a),
                },
                't' => match value().as_deref() {
                    Some(
                        t @ ("x1" | "x2" | "x4" | "o1" | "o2" | "o4" | "u1" | "u2" | "u4" | "d1"
                        | "d2" | "d4" | "c"),
                    ) => t.clone_into(&mut format),
                    _ => return self.bad_option(name, a),
                },
                'c' if rest.is_empty() => "c".clone_into(&mut format),
                'x' if rest.is_empty() => "x2".clone_into(&mut format),
                'b' if rest.is_empty() => "o1".clone_into(&mut format),
                _ => return self.bad_option(name, a),
            }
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
        let line =
            |at: usize, chunk: &[u8]| format!("{}{}\n", offset(at), od_columns(chunk, &format));
        dump(data, all, &line, &mut o.stdout);
        if base != 'n' {
            o.stdout
                .extend_from_slice(format!("{}\n", offset(data.len())).as_bytes());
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
                let data = self
                    .device_bytes(n, path != "/dev/zero")
                    .ok_or(FsError::TooLarge)?;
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
                        // Nothing copied is still given a unit.
                        (
                            "rate",
                            Value::from(if bytes == 0 {
                                "0.0 kB".into()
                            } else {
                                si(rate)
                            }),
                        ),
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
        let (mut max_lines, mut eof, mut arg_file) = (None, None, None);
        let accepted = self.opt_str(name, "flags");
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
            // A long option is the letter it stands for, with its `=value` attached.
            let (letter, attached) = if let Some(long) = flag.strip_prefix('-') {
                let (word, value) = long.split_once('=').unwrap_or((long, ""));
                let letter = match word {
                    "null" => '0',
                    "no-run-if-empty" => 'r',
                    "verbose" => 't',
                    "max-args" => 'n',
                    "max-lines" => 'L',
                    "max-procs" => 'P',
                    "max-chars" => 's',
                    "replace" => 'i',
                    "delimiter" => 'd',
                    "eof" => 'e',
                    "arg-file" => 'a',
                    "exit" => 'x',
                    "open-tty" => 'o',
                    _ => return self.bad_option(name, &a),
                };
                (letter, value.to_owned())
            } else {
                let mut chars = flag.chars();
                let letter = chars.next().unwrap_or_default();
                (letter, chars.as_str().to_owned())
            };
            if accepted.as_ref().is_some_and(|f| !f.contains(letter)) {
                return self.bad_option(name, &format!("-{letter}"));
            }
            let mut value = || {
                if !attached.is_empty() {
                    return Some(attached.clone());
                }
                let (v, tail) = rest.split_first()?;
                rest = tail;
                Some(octets::decode(v))
            };
            match letter {
                // Flags that take no value may be written together.
                '0' | 'r' | 't' | 'x' | 'o' => {
                    for c in std::iter::once(letter).chain(attached.chars()) {
                        match c {
                            '0' => delimiter = Some(0),
                            'r' => skip_empty = true,
                            't' => trace = true,
                            'x' | 'o' => {}
                            _ => return self.bad_option(name, &format!("-{c}")),
                        }
                    }
                }
                'n' | 'L' | 'P' | 's' => {
                    let number = value().and_then(|v| v.parse::<usize>().ok());
                    match (letter, number) {
                        ('n', Some(n)) if n > 0 => per = Some(n),
                        ('L', Some(n)) if n > 0 => max_lines = Some(n),
                        // Commands run one after the other whatever is asked.
                        ('P' | 's', Some(_)) => {}
                        _ => return self.bad_option(name, &a),
                    }
                }
                'l' => {
                    max_lines = Some(
                        attached
                            .parse::<usize>()
                            .ok()
                            .filter(|n| *n > 0)
                            .unwrap_or(1),
                    );
                }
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
                'E' => eof = value().map(|v| octets::encode(&v).into_owned()),
                'e' => {
                    eof = (!attached.is_empty()).then(|| octets::encode(&attached).into_owned());
                }
                'a' => arg_file = value(),
                'd' => match value().map(|v| (v.len(), v)) {
                    Some((1, v)) => delimiter = v.bytes().next(),
                    Some((2, v)) if v == r"\n" => delimiter = Some(b'\n'),
                    Some((2, v)) if v == r"\0" => delimiter = Some(0),
                    Some((2, v)) if v == r"\t" => delimiter = Some(b'\t'),
                    _ => return self.bad_option(name, &a),
                },
                _ => return self.bad_option(name, &a),
            }
        }
        let data = match arg_file {
            Some(file) => match self.read_file(&file) {
                Ok(d) => Some(d),
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), &file, 1);
                    return o;
                }
            },
            None => None,
        };
        let mut command: Vec<Vec<u8>> = rest.to_vec();
        if command.is_empty() {
            command.push(b"echo".to_vec());
        }
        let data = data.or(stdin).unwrap_or_default();
        if !self.ctx.meter.work(64 + data.len() as u64 / 4)
            || !self.ctx.meter.build(data.len().saturating_mul(2))
        {
            return o;
        }
        // `-L`: a line that ends in a blank goes on in the next.
        let mut lines_of: Vec<usize> = Vec::new();
        let (mut items, open) = match max_lines {
            Some(_) if delimiter.is_none() && replace.is_none() => {
                let mut items = Vec::new();
                let mut open = None;
                let mut joined = Vec::new();
                for line in data.split_inclusive(|c| *c == b'\n') {
                    joined.extend_from_slice(line);
                    let body = line.strip_suffix(b"\n").unwrap_or(line);
                    if body.ends_with(b" ") || body.ends_with(b"\t") {
                        if joined.ends_with(b"\n") {
                            joined.pop();
                        }
                        continue;
                    }
                    let (mut some, unmatched) = xargs_items(&joined, None, false);
                    joined.clear();
                    if !some.is_empty() {
                        lines_of.push(some.len());
                        items.append(&mut some);
                    }
                    open = open.or(unmatched);
                }
                (items, open)
            }
            _ => xargs_items(&data, delimiter, replace.is_some() && delimiter.is_none()),
        };
        // `-E`: what follows the end string is not read.
        if let Some(eof) = eof.filter(|_| delimiter.is_none())
            && let Some(at) = items.iter().position(|i| *i == eof)
        {
            items.truncate(at);
        }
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
            // With `-L`, the items of so many lines go to one command.
            let mut line_ends = Vec::new();
            if let Some(per_command) = max_lines {
                let mut total = 0;
                for (i, count) in lines_of.iter().enumerate() {
                    total += count;
                    if (i + 1) % per_command == 0 {
                        line_ends.push(total);
                    }
                }
            }
            for (at, item) in items.into_iter().enumerate() {
                if n >= most
                    || (n > 0 && size + item.len() > XARGS_BYTES)
                    || (n > 0 && line_ends.binary_search(&at).is_ok())
                {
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
    pub(super) fn runs(&self, name: &str) -> bool {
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
        let flag = |s: &Self, key: &str, otherwise: bool| {
            s.d.option(name, key)
                .and_then(Json::as_bool)
                .unwrap_or(otherwise)
        };
        let flavor = sed::Flavor {
            gnu: flag(self, "gnu", true),
            lenient: flag(self, "lenient", false),
        };
        let (mut quiet, mut extended, mut separate, mut zero) = (false, false, false, false);
        let mut in_place: Option<String> = None;
        let mut scripts: Vec<Vec<u8>> = Vec::new();
        let mut script_files = Vec::new();
        let mut operands = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if a == "--" {
                operands.extend(it.by_ref().cloned());
                break;
            }
            if let Some(long) = a.strip_prefix("--") {
                let (word, value) = match long.split_once('=') {
                    Some((w, v)) => (w, Some(v.to_owned())),
                    None => (long, None),
                };
                match word {
                    "quiet" | "silent" => quiet = true,
                    "regexp-extended" => extended = true,
                    "separate" if flavor.gnu => separate = true,
                    "null-data" if flavor.gnu => zero = true,
                    "in-place" => in_place = Some(value.unwrap_or_default()),
                    "expression" => {
                        let v = value.or_else(|| it.next().cloned()).unwrap_or_default();
                        scripts.push(octets::encode(&v).into_owned());
                    }
                    "file" => script_files.extend(value.or_else(|| it.next().cloned())),
                    _ => return self.bad_option(name, a),
                }
                continue;
            }
            let Some(cluster) = a.strip_prefix('-').filter(|c| !c.is_empty()) else {
                operands.push(a.clone());
                continue;
            };
            for (i, c) in cluster.char_indices() {
                let rest = cluster.get(i + c.len_utf8()..).unwrap_or_default();
                match c {
                    'n' => quiet = true,
                    'E' | 'r' => extended = true,
                    's' if flavor.gnu => separate = true,
                    'z' if flavor.gnu => zero = true,
                    'e' | 'f' => {
                        let value = if rest.is_empty() {
                            it.next().cloned()
                        } else {
                            Some(rest.to_owned())
                        };
                        let Some(value) = value else {
                            return self.bad_option(name, a);
                        };
                        if c == 'e' {
                            scripts.push(octets::encode(&value).into_owned());
                        } else {
                            script_files.push(value);
                        }
                        break;
                    }
                    'i' => {
                        in_place = Some(rest.to_owned());
                        break;
                    }
                    _ => return self.bad_option(name, &format!("-{c}")),
                }
            }
        }
        for file in script_files {
            match self.read_file(&file) {
                Ok(mut data) => {
                    if data.ends_with(b"\n") {
                        data.pop();
                    }
                    scripts.push(data);
                }
                Err(e) => {
                    let extra = x([("path", Value::from(file)), ("error", Value::from(e.key()))]);
                    self.fail(&mut o, name, "no_script_file", extra, 1);
                    return o;
                }
            }
        }
        if scripts.is_empty() {
            if operands.is_empty() {
                self.fail(&mut o, name, "usage", BTreeMap::new(), 1);
                return o;
            }
            scripts.push(octets::encode(&operands.remove(0)).into_owned());
        }
        let size = scripts.iter().map(Vec::len).sum::<usize>();
        if !self.ctx.meter.work(64 + size as u64 * 8)
            || !self.ctx.meter.build(size.saturating_mul(64))
        {
            return o;
        }
        let script = match sed::Script::parse(&scripts, extended, flavor) {
            Ok(s) => s,
            Err(e) => {
                self.sed_error(&mut o, name, &e);
                return o;
            }
        };
        if in_place.is_some() && operands.is_empty() {
            self.fail(&mut o, name, "no_input_files", BTreeMap::new(), 4);
            return o;
        }
        if operands.is_empty() {
            operands.push("-".to_owned());
        }
        let files = script.files();
        let mut reads = BTreeMap::new();
        for file in files.read {
            // A file that cannot be read is as if empty.
            if let Ok(data) = self.read_file(&file) {
                reads.insert(file, data);
            }
        }
        // What `w` names is emptied before the first line.
        for file in &files.write {
            if !matches!(file.as_str(), "/dev/stdout" | "/dev/stderr")
                && let Err(e) = self.write_file(file, b"", false, WriteCause::Builtin)
            {
                let extra = x([
                    ("path", Value::from(file.clone())),
                    ("error", Value::from(e.key())),
                ]);
                self.fail(&mut o, name, "cannot_write", extra, 4);
                return o;
            }
        }
        let delimiter = if zero { b'\0' } else { b'\n' };
        let max = self.ctx.limits.max_file_bytes;
        let mut texts: Vec<(String, Vec<u8>)> = Vec::new();
        let mut held = 0usize;
        for f in &operands {
            if let Some(mut d) = self.operand(name, f, &mut stdin, &mut o) {
                d.truncate(max.saturating_sub(held));
                held += d.len();
                texts.push((f.clone(), d));
            }
        }
        let read_status = o.status;
        // Each file of `-i` and `-s` is a stream of its own.
        let streams: Vec<Vec<usize>> = if in_place.is_some() || separate {
            (0..texts.len()).map(|i| vec![i]).collect()
        } else {
            vec![(0..texts.len()).collect()]
        };
        let mut status = read_status;
        let mut written: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for stream in streams {
            if self.exhausted() {
                break;
            }
            let mut input = sed::Input::new();
            for (name, data) in stream.iter().filter_map(|i| texts.get(*i)) {
                input.push(name, data, delimiter);
            }
            if !self.ctx.meter.build(input.lines.len().saturating_mul(40)) {
                break;
            }
            let run = script.run(&input, &reads, quiet, delimiter, max, &self.ctx.meter);
            if run.truncated {
                self.ctx.emit(ShellEvent::Anomaly {
                    kind: "output_truncated".to_owned(),
                    detail: format!("{max} bytes"),
                });
            }
            for (file, data) in run.written {
                let into = written.entry(file).or_default();
                if into.len().saturating_add(data.len()) <= max {
                    into.extend(data);
                }
            }
            o.stderr.extend(run.err);
            match &in_place {
                None => {
                    if o.stdout.len() <= max {
                        o.stdout.extend(run.out);
                    }
                }
                Some(suffix) => {
                    let Some((file, data)) = stream.first().and_then(|i| texts.get(*i)) else {
                        continue;
                    };
                    if self.exhausted() {
                        break;
                    }
                    let mut saved = Ok(());
                    if !suffix.is_empty() {
                        let copy = format!("{file}{suffix}");
                        saved = self
                            .write_file(&copy, data, false, WriteCause::Copy)
                            .map(|_| ());
                    }
                    let saved = saved
                        .and_then(|()| self.write_file(file, &run.out, false, WriteCause::Builtin));
                    if let Err(e) = saved {
                        self.fail_path(&mut o, name, e.key(), file, 4);
                        status = o.status;
                    }
                }
            }
            if let Some(e) = run.failed {
                self.sed_error(&mut o, name, &e);
                status = o.status;
                break;
            }
            if let Some(code) = run.status {
                if code != 0 {
                    status = i32::from(code);
                }
                break;
            }
        }
        for (file, data) in written {
            if !matches!(file.as_str(), "/dev/stdout" | "/dev/stderr")
                && let Err(e) = self.write_file(&file, &data, false, WriteCause::Builtin)
            {
                self.fail_path(&mut o, name, e.key(), &file, 4);
                status = o.status;
            }
        }
        o.status = status;
        o
    }

    fn sed_error(&mut self, o: &mut Outcome, name: &str, e: &sed::Error) {
        let extra = x([
            ("column", Value::from(e.at as u64)),
            ("pos", Value::from(e.at as u64)),
            ("expression", Value::from(e.expression as u64)),
            ("command", Value::from(e.command.clone())),
        ]);
        self.fail(o, name, e.key, extra, 1);
        // A real `sed` would have run it: the dialect's text stands in, as a miss.
        if e.key == "unknown_command" && e.command == "e" {
            o.missing = Some(MissReason::UnsupportedArguments);
        }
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
