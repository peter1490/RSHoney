//! Small coreutils: path words, line filters and wrappers that run another command.
//! All of them work on the virtual filesystem and the command's own input.

use super::fs::ShellFs as _;
use std::collections::BTreeMap;

use minijinja::value::Value;
use serde_json::Value as Json;

use super::builtins::x1;
use super::engine::{Outcome, ShellEngine};
use super::sys::parse;
use crate::engine::{Interaction, Response};
use crate::event::WriteCause;

/// Bytes `yes` writes before it stops, where a real one runs until its reader leaves.
const YES_BYTES: usize = 64 * 1024;

fn crc32_posix(data: &[u8]) -> u32 {
    let mut crc: u32 = 0;
    let mut step = |byte: u8| {
        crc ^= u32::from(byte) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04C1_1DB7
            } else {
                crc << 1
            };
        }
    };
    for b in data {
        step(*b);
    }
    let mut n = data.len() as u64;
    while n > 0 {
        step((n & 0xff) as u8);
        n >>= 8;
    }
    !crc
}

fn lines_of(data: &[u8]) -> Vec<&[u8]> {
    data.split_inclusive(|b| *b == b'\n').collect()
}

fn basename_of(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return if path.is_empty() { "" } else { "/" };
    }
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

fn dirname_of(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return if path.is_empty() { "." } else { "/" };
    }
    match trimmed.rfind('/') {
        Some(0) => "/",
        Some(i) => trimmed.get(..i).map_or(".", |d| {
            let d = d.trim_end_matches('/');
            if d.is_empty() { "/" } else { d }
        }),
        None => ".",
    }
}

impl ShellEngine {
    /// Reads the operands (standard input without any, or for `-`), reporting failures.
    fn text_inputs(
        &mut self,
        cmd: &str,
        files: &[String],
        stdin: Option<Vec<u8>>,
        o: &mut Outcome,
    ) -> Vec<u8> {
        let max = self.ctx.limits.max_file_bytes;
        if files.is_empty() {
            return stdin.unwrap_or_default();
        }
        let mut unread = stdin;
        let mut all = Vec::new();
        for f in files.iter().take(256) {
            let data = if f == "-" {
                unread.take().unwrap_or_default()
            } else {
                match self.read_file(f) {
                    Ok(d) => d,
                    Err(e) => {
                        self.fail_path(o, cmd, e.key(), f, 1);
                        continue;
                    }
                }
            };
            all.extend(data);
            if all.len() > max {
                all.truncate(max);
                break;
            }
        }
        all
    }

    pub(super) fn b_basename(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "s");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        if let Some(o) = self.refused_flag(name, &p, "asz") {
            return o;
        }
        let mut o = Outcome::default();
        if p.operands.is_empty() {
            self.say(
                &mut o,
                name,
                "missing_operand",
                BTreeMap::new(),
                1,
                true,
                true,
            );
            return o;
        }
        let suffix = p.values.get(&'s').cloned();
        let many = p.has('a') || suffix.is_some();
        let (names, suffix): (&[String], Option<String>) = if many {
            (&p.operands, suffix)
        } else {
            let (first, rest) = p.operands.split_at(1.min(p.operands.len()));
            (first, rest.first().cloned())
        };
        let mut out = String::new();
        for n in names.iter().take(256) {
            let mut base = basename_of(n);
            if let Some(s) = &suffix
                && base != s
                && let Some(cut) = base.strip_suffix(s.as_str())
                && !s.is_empty()
            {
                base = cut;
            }
            out.push_str(base);
            out.push(if p.has('z') { '\0' } else { '\n' });
        }
        o.stdout = super::octets::encode(&out).into_owned();
        o
    }

    pub(super) fn b_dirname(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        if let Some(o) = self.refused_flag(name, &p, "z") {
            return o;
        }
        let mut o = Outcome::default();
        if p.operands.is_empty() {
            self.say(
                &mut o,
                name,
                "missing_operand",
                BTreeMap::new(),
                1,
                true,
                true,
            );
            return o;
        }
        let mut out = String::new();
        for n in p.operands.iter().take(256) {
            out.push_str(dirname_of(n));
            out.push(if p.has('z') { '\0' } else { '\n' });
        }
        o.stdout = super::octets::encode(&out).into_owned();
        o
    }

    pub(super) fn b_readlink(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        if let Some(o) = self.refused_flag(name, &p, "femnqsvz") {
            return o;
        }
        let canonical = p.has('f') || p.has('e') || p.has('m');
        let mut o = Outcome::default();
        for want in p.operands.iter().take(64) {
            let Ok(path) = self.path(want) else {
                o.status = 1;
                continue;
            };
            let found = if canonical {
                self.canonical_of(want, p.has('e'), p.has('m'))
            } else {
                self.fs
                    .lstat(&path)
                    .ok()
                    .and_then(|m| m.target)
                    .filter(|t| !t.is_empty())
            };
            match found {
                Some(t) => {
                    o.stdout.extend_from_slice(&super::octets::encode(&t));
                    if !p.has('n') {
                        o.stdout.push(if p.has('z') { 0 } else { b'\n' });
                    }
                }
                None => o.status = 1,
            }
        }
        o
    }

    /// The path `want` leads to: every link followed. With `must`, it has to exist; with
    /// `missing`, parts may be absent; otherwise all but the last must be there.
    fn canonical_of(&self, want: &str, must: bool, missing: bool) -> Option<String> {
        let path = self.path(want).ok()?;
        if let Ok(p) = self.fs.canonicalize(&path) {
            return Some(p.to_string());
        }
        if must {
            return None;
        }
        let text = path.to_string();
        let parent = self.fs.canonicalize(&path.parent());
        let last = text.rsplit('/').next().unwrap_or_default();
        match parent {
            Ok(dir) => Some(dir.join(last).to_string()),
            Err(_) if missing => Some(text),
            Err(_) => None,
        }
    }

    pub(super) fn b_realpath(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        if let Some(o) = self.refused_flag(name, &p, "emsqz") {
            return o;
        }
        let mut o = Outcome::default();
        for want in p.operands.iter().take(64) {
            match self.canonical_of(want, p.has('e'), p.has('m')) {
                Some(t) => {
                    o.stdout.extend_from_slice(&super::octets::encode(&t));
                    o.stdout.push(if p.has('z') { 0 } else { b'\n' });
                }
                None => {
                    if !p.has('q') {
                        self.fail_path(&mut o, name, "no_such_file", want, 1);
                    }
                    o.status = 1;
                }
            }
        }
        o
    }

    pub(super) fn b_rev(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let p = parse(args, "");
        if let Some(o) = self.refused_flag(name, &p, "") {
            return o;
        }
        let mut o = Outcome::default();
        let data = self.text_inputs(name, &p.operands, stdin, &mut o);
        let mut out = Vec::with_capacity(data.len());
        for line in lines_of(&data) {
            let (body, end) = match line.strip_suffix(b"\n") {
                Some(b) => (b, true),
                None => (line, false),
            };
            match std::str::from_utf8(body) {
                Ok(s) => out.extend_from_slice(s.chars().rev().collect::<String>().as_bytes()),
                Err(_) => out.extend(body.iter().rev()),
            }
            if end {
                out.push(b'\n');
            }
        }
        o.stdout = out;
        o
    }

    pub(super) fn b_tac(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let p = parse(args, "s");
        if let Some(o) = self.refused_flag(name, &p, "") {
            return o;
        }
        let mut o = Outcome::default();
        let data = self.text_inputs(name, &p.operands, stdin, &mut o);
        o.stdout = lines_of(&data)
            .into_iter()
            .rev()
            .flatten()
            .copied()
            .collect();
        o
    }

    pub(super) fn b_nl(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let p = parse(args, "bnwsvi");
        if let Some(o) = self.refused_flag(name, &p, "bnwsvi") {
            return o;
        }
        let all = p.values.get(&'b').is_some_and(|b| b == "a");
        let width = p
            .values
            .get(&'w')
            .and_then(|w| w.parse::<usize>().ok())
            .unwrap_or(6)
            .clamp(1, 32);
        let sep = p.values.get(&'s').cloned().unwrap_or_else(|| "\t".into());
        let step: u64 = p.values.get(&'i').and_then(|w| w.parse().ok()).unwrap_or(1);
        let mut n: u64 = p.values.get(&'v').and_then(|w| w.parse().ok()).unwrap_or(1);
        let format = p.values.get(&'n').cloned().unwrap_or_else(|| "rn".into());
        let mut o = Outcome::default();
        let data = self.text_inputs(name, &p.operands, stdin, &mut o);
        let mut out = Vec::new();
        for line in lines_of(&data) {
            if out.len() > self.output_bound() {
                break;
            }
            let blank = line == b"\n" || line.is_empty();
            if blank && !all {
                // An unnumbered line is padded to the number's width and separator.
                out.extend(std::iter::repeat_n(b' ', width + sep.len()));
                out.extend_from_slice(line);
                continue;
            }
            let number = match format.as_str() {
                "ln" => format!("{n:<width$}"),
                "rz" => format!("{n:0width$}"),
                _ => format!("{n:>width$}"),
            };
            out.extend_from_slice(number.as_bytes());
            out.extend_from_slice(sep.as_bytes());
            out.extend_from_slice(line);
            n = n.saturating_add(step);
        }
        o.stdout = out;
        o
    }

    pub(super) fn b_paste(
        &mut self,
        name: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let p = parse(args, "d");
        if let Some(o) = self.refused_flag(name, &p, "dsz") {
            return o;
        }
        let delims: Vec<u8> = {
            let d = p.values.get(&'d').cloned().unwrap_or_else(|| "\t".into());
            let mut out = Vec::new();
            let mut it = d.bytes();
            while let Some(b) = it.next() {
                if b == b'\\' {
                    out.push(match it.next() {
                        Some(b'n') => b'\n',
                        Some(b't') => b'\t',
                        Some(b'0') => 0,
                        Some(c) => c,
                        None => b'\\',
                    });
                } else {
                    out.push(b);
                }
            }
            if out.is_empty() {
                out.push(b'\t');
            }
            out
        };
        let delim = |k: usize| -> Option<u8> {
            delims
                .get(k % delims.len().max(1))
                .copied()
                .filter(|d| *d != 0)
        };
        let mut o = Outcome::default();
        let names = if p.operands.is_empty() {
            vec!["-".to_owned()]
        } else {
            p.operands.clone()
        };
        let mut shared = stdin.unwrap_or_default();
        let mut stdin_lines: std::collections::VecDeque<Vec<u8>> =
            lines_of(&shared).into_iter().map(<[u8]>::to_vec).collect();
        shared.clear();
        let mut columns = Vec::new();
        for f in names.iter().take(64) {
            if f == "-" {
                columns.push(None);
                continue;
            }
            match self.read_file(f) {
                Ok(d) => columns.push(Some(
                    lines_of(&d)
                        .into_iter()
                        .map(<[u8]>::to_vec)
                        .collect::<std::collections::VecDeque<_>>(),
                )),
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    return o;
                }
            }
        }
        let chomp = |mut l: Vec<u8>| {
            if l.last() == Some(&b'\n') {
                l.pop();
            }
            l
        };
        let mut out = Vec::new();
        if p.has('s') {
            for col in &mut columns {
                let source = match col {
                    Some(c) => c,
                    None => &mut stdin_lines,
                };
                let mut k = 0;
                while let Some(line) = source.pop_front() {
                    if k > 0
                        && let Some(d) = delim(k - 1)
                    {
                        out.push(d);
                    }
                    out.extend(chomp(line));
                    k += 1;
                }
                out.push(b'\n');
                if out.len() > self.output_bound() {
                    break;
                }
            }
        } else {
            loop {
                let mut row = Vec::new();
                let mut any = false;
                for (k, col) in columns.iter_mut().enumerate() {
                    let line = match col {
                        Some(c) => c.pop_front(),
                        None => stdin_lines.pop_front(),
                    };
                    if k > 0
                        && let Some(d) = delim(k - 1)
                    {
                        row.push(d);
                    }
                    if let Some(l) = line {
                        any = true;
                        row.extend(chomp(l));
                    }
                }
                if !any || out.len() > self.output_bound() {
                    break;
                }
                out.extend(row);
                out.push(b'\n');
            }
        }
        o.stdout = out;
        o
    }

    pub(super) fn b_cksum(
        &mut self,
        name: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let p = parse(args, "");
        if let Some(o) = self.refused_flag(name, &p, "") {
            return o;
        }
        let mut o = Outcome::default();
        if p.operands.is_empty() {
            let d = stdin.unwrap_or_default();
            o.stdout = format!("{} {}\n", crc32_posix(&d), d.len()).into_bytes();
            return o;
        }
        for f in p.operands.iter().take(64) {
            match self.read_file(f) {
                Ok(d) => {
                    let line = format!("{} {} {f}\n", crc32_posix(&d), d.len());
                    o.stdout.extend_from_slice(&super::octets::encode(&line));
                }
                Err(e) => self.fail_path(&mut o, name, e.key(), f, 1),
            }
        }
        o
    }

    pub(super) fn b_mktemp(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "p");
        if let Some(o) = self.refused_flag(name, &p, "dqup t") {
            return o;
        }
        let mut o = Outcome::default();
        let template = p
            .operands
            .first()
            .cloned()
            .unwrap_or_else(|| "tmp.XXXXXXXXXX".to_owned());
        let dir = p.values.get(&'p').cloned().or_else(|| {
            (p.operands.is_empty() || p.has('t')).then(|| {
                self.vars
                    .get("TMPDIR")
                    .filter(|d| !d.is_empty())
                    .unwrap_or("/tmp")
                    .to_owned()
            })
        });
        let xs = template.chars().rev().take_while(|c| *c == 'X').count();
        if xs < 3 {
            self.say(
                &mut o,
                name,
                "too_few_x",
                x1("arg", template.clone()),
                1,
                true,
                true,
            );
            return o;
        }
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let mut random = vec![0u8; xs.min(64)];
        self.ctx.env.fill_random(&mut random);
        let fill: String = random
            .iter()
            .map(|b| {
                char::from(
                    *ALPHABET
                        .get(usize::from(*b) % ALPHABET.len())
                        .unwrap_or(&b'x'),
                )
            })
            .collect();
        let stem = template.get(..template.len() - xs).unwrap_or_default();
        let base = format!("{stem}{fill}");
        let path = match &dir {
            Some(d) => format!("{}/{base}", d.trim_end_matches('/')),
            None => base,
        };
        let made = if p.has('u') {
            Ok(())
        } else if p.has('d') {
            match self.path(&path) {
                Ok(at) => {
                    let who = self.creator(0o700);
                    self.fs.mkdir(&at, who)
                }
                Err(e) => Err(e),
            }
        } else {
            let made = self.write_file(&path, b"", false, WriteCause::Redirect);
            made.and_then(|at| self.fs.set_mode(&at, 0o600))
        };
        match made {
            Ok(()) => o.stdout = super::octets::encode(&format!("{path}\n")).into_owned(),
            Err(_) if p.has('q') => o.status = 1,
            Err(_) => {
                let mut extra = x1("path", path.clone());
                extra.insert("directory", Value::from(p.has('d')));
                self.say(&mut o, name, "failed", extra, 1, true, true);
            }
        }
        o
    }

    pub(super) fn b_yes(&mut self, args: &[String]) -> Outcome {
        let line = if args.is_empty() {
            "y".to_owned()
        } else {
            args.join(" ")
        };
        let mut out = Vec::new();
        let limit = YES_BYTES.min(self.output_bound());
        while out.len() < limit {
            out.extend_from_slice(&super::octets::encode(&line));
            out.push(b'\n');
        }
        self.ctx.meter.work(out.len() as u64 / 16);
        Outcome::ok(out)
    }

    pub(super) fn b_clear(&mut self, name: &str) -> Outcome {
        let mut o = Outcome::default();
        // `clear` is a program: it sees the exported environment only.
        let terminal = self
            .vars
            .exported()
            .into_iter()
            .any(|(k, v)| k == "TERM" && !v.is_empty());
        let needs = self
            .d
            .option(name, "needs_terminal")
            .and_then(Json::as_bool)
            != Some(false);
        if !terminal && needs {
            self.say(&mut o, name, "no_term", BTreeMap::new(), 1, true, true);
        } else {
            self.say(&mut o, name, "output", BTreeMap::new(), 0, true, false);
        }
        o
    }

    pub(super) fn b_printenv(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "");
        if let Some(o) = self.refused_flag(name, &p, "0") {
            return o;
        }
        let end = if p.has('0') { '\0' } else { '\n' };
        let env: Vec<(String, String)> = self
            .vars
            .exported()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let mut out = String::new();
        let mut status = 0;
        if p.operands.is_empty() {
            for (k, v) in &env {
                out.push_str(&format!("{k}={v}{end}"));
            }
        } else {
            for want in p.operands.iter().take(64) {
                match env.iter().find(|(k, _)| k == want) {
                    Some((_, v)) => out.push_str(&format!("{v}{end}")),
                    None => status = 1,
                }
            }
        }
        let mut o = Outcome::ok(super::octets::encode(&out).into_owned());
        o.status = status;
        o
    }

    pub(super) fn b_arch(&mut self) -> Outcome {
        let m = self.fact("machine").unwrap_or_default();
        Outcome::ok(format!("{m}\n").into_bytes())
    }

    pub(super) fn b_logname(&mut self, name: &str) -> Outcome {
        let mut o = Outcome::default();
        if self.tty {
            o.stdout = format!("{}\n", self.user.name).into_bytes();
        } else {
            self.say(&mut o, name, "no_login", BTreeMap::new(), 1, true, true);
        }
        o
    }

    /// `times` of the shell and its children: nothing measurable was used.
    pub(super) fn b_times(&mut self, name: &str) -> Outcome {
        let mut o = Outcome::default();
        self.say(&mut o, name, "output", BTreeMap::new(), 0, true, false);
        o
    }

    /// `shopt [-squp] [name…]`: the options the dialect lists; `nullglob`, `dotglob` and
    /// `failglob` change how patterns expand.
    pub(super) fn b_shopt(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "");
        if let Some(o) = self.refused_flag(name, &p, "squpo") {
            return o;
        }
        let mut o = Outcome::default();
        // The options in the order the shell lists them.
        let names: Vec<(String, bool)> = self
            .d
            .option("shopt", "names")
            .and_then(serde_json::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|row| {
                        let row = row.as_array()?;
                        Some((row.first()?.as_str()?.to_owned(), row.get(1)?.as_bool()?))
                    })
                    .take(256)
                    .collect()
            })
            .unwrap_or_default();
        // An interactive shell starts with some of them set.
        let interactive: Vec<String> = self
            .d
            .option("shopt", "interactive")
            .and_then(serde_json::Value::as_array)
            .filter(|_| self.interactive)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let current = |me: &Self, k: &str| -> Option<bool> {
            let listed = names.iter().find(|n| n.0 == k).map(|n| n.1);
            me.shopts
                .get(k)
                .copied()
                .or_else(|| listed.map(|on| on || interactive.iter().any(|i| i == k)))
        };
        let wanted: Vec<String> = if p.operands.is_empty() {
            names.iter().map(|n| n.0.clone()).collect()
        } else {
            p.operands.clone()
        };
        for k in wanted.iter().take(256) {
            let Some(on) = current(self, k) else {
                self.say(
                    &mut o,
                    name,
                    "invalid",
                    x1("name", k.clone()),
                    1,
                    true,
                    true,
                );
                continue;
            };
            if p.has('s') || p.has('u') {
                if !p.operands.is_empty() {
                    self.shopts.insert(k.clone(), p.has('s'));
                    continue;
                }
                // `shopt -s` without names lists the options that are set.
                if on != p.has('s') {
                    continue;
                }
            } else if p.has('q') {
                if !on {
                    o.status = 1;
                }
                continue;
            } else if !on && !p.operands.is_empty() {
                o.status = 1;
            }
            let mut extra = x1("name", k.clone());
            extra.insert("on", Value::from(on));
            if p.has('p') {
                let flag = if on { "-s" } else { "-u" };
                o.stdout
                    .extend_from_slice(format!("shopt {flag} {k}\n").as_bytes());
            } else {
                let status = o.status;
                self.say(&mut o, name, "line", extra, status, true, false);
                o.status = status;
            }
        }
        o
    }

    /// `nice`, `setsid`, `stdbuf`, `ionice`: the command they run, as if run directly.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn b_wrapper(
        &mut self,
        imp: &str,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut i = 1;
        while let Some(a) = argv.get(i) {
            if a.first() != Some(&b'-') || a.len() < 2 {
                break;
            }
            i += 1;
            if a.as_slice() == b"--" {
                break;
            }
            let takes_value = matches!(
                (imp, a.as_slice()),
                ("nice", b"-n")
                    | ("ionice", b"-c" | b"-n" | b"-p")
                    | ("stdbuf", b"-i" | b"-o" | b"-e")
            );
            if takes_value {
                i += 1;
            }
        }
        let rest: Vec<Vec<u8>> = argv.iter().skip(i).cloned().collect();
        if rest.is_empty() {
            let mut o = Outcome::default();
            match imp {
                "nice" => o.stdout = b"0\n".to_vec(),
                "ionice" => self.say(&mut o, name, "none", BTreeMap::new(), 0, true, false),
                _ => self.say(
                    &mut o,
                    name,
                    "missing_operand",
                    BTreeMap::new(),
                    125,
                    true,
                    true,
                ),
            }
            return o;
        }
        self.dispatch(rest, stdin, tty, out, io).await
    }

    /// bash's `time`: the command runs as typed, then the report goes to standard error.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn b_time(
        &mut self,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let posix = argv.get(1).is_some_and(|a| a.as_slice() == b"-p");
        let rest: Vec<Vec<u8>> = argv
            .iter()
            .skip(if posix { 2 } else { 1 })
            .cloned()
            .collect();
        let mut o = if rest.is_empty() {
            Outcome::default()
        } else {
            self.dispatch(rest, stdin, tty, out, io).await
        };
        let status = o.status;
        let key = if posix { "posix" } else { "report" };
        // The command took what it says it waited, and a little to start.
        let ms = match o.delay_ms {
            0 => 0,
            d => d.saturating_add(1),
        };
        let (minutes, seconds, millis) = (ms / 60_000, ms / 1000 % 60, ms % 1000);
        let mut extra = BTreeMap::new();
        extra.insert(
            "real",
            Value::from(format!("{minutes}m{seconds}.{millis:03}s")),
        );
        extra.insert(
            "real_s",
            Value::from(format!("{}.{:02}", ms / 1000, millis / 10)),
        );
        extra.insert(
            "real_bb",
            Value::from(format!("{minutes}m {seconds}.{:02}s", millis / 10)),
        );
        self.say(&mut o, name, key, extra, status, true, true);
        o.status = status;
        o
    }

    /// `timeout DURATION command`: a `sleep` longer than the duration is cut short.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn b_timeout(
        &mut self,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut i = 1;
        let mut preserve = false;
        let mut signal_kill = false;
        while let Some(a) = argv.get(i) {
            if a.first() != Some(&b'-') || a.len() < 2 {
                break;
            }
            i += 1;
            match a.as_slice() {
                b"--preserve-status" => preserve = true,
                b"-s" | b"--signal" => {
                    signal_kill = argv.get(i).is_some_and(|s| s == b"KILL" || s == b"9");
                    i += 1;
                }
                b"-k" | b"--kill-after" => i += 1,
                b"-t" => {}
                other => signal_kill |= other == b"-s9" || other == b"-sKILL",
            }
        }
        let Some(duration) = argv.get(i) else {
            let mut o = Outcome::default();
            self.say(
                &mut o,
                name,
                "missing_operand",
                BTreeMap::new(),
                125,
                true,
                true,
            );
            return o;
        };
        let text = super::octets::decode(duration);
        let Some(limit) = duration_ms(&text) else {
            let mut o = Outcome::default();
            self.say(&mut o, name, "invalid", x1("arg", text), 125, true, true);
            return o;
        };
        let rest: Vec<Vec<u8>> = argv.iter().skip(i + 1).cloned().collect();
        if rest.is_empty() {
            let mut o = Outcome::default();
            self.say(
                &mut o,
                name,
                "missing_operand",
                BTreeMap::new(),
                125,
                true,
                true,
            );
            return o;
        }
        let sleeps = rest
            .first()
            .is_some_and(|c| c.as_slice() == b"sleep" || c.ends_with(b"/sleep"));
        let wants: u64 = rest
            .iter()
            .skip(1)
            .filter_map(|a| duration_ms(&super::octets::decode(a)))
            .fold(0, u64::saturating_add);
        if sleeps && limit > 0 && wants > limit {
            let mut o = Outcome {
                delay_ms: self.take_delay(limit),
                ..Outcome::default()
            };
            self.say(&mut o, name, "expired", BTreeMap::new(), 124, false, false);
            if self.text(name, "expired", BTreeMap::new()).is_some() {
                self.say(&mut o, name, "expired", BTreeMap::new(), 124, true, true);
            }
            o.status = if signal_kill {
                137
            } else if preserve {
                143
            } else {
                o.status
            };
            return o;
        }
        self.dispatch(rest, stdin, tty, out, io).await
    }
}

/// `5`, `0.5`, `2m`, `1h`, `inf` as milliseconds.
pub(super) fn duration_ms(s: &str) -> Option<u64> {
    if s == "inf" || s == "infinity" {
        return Some(u64::MAX / 2);
    }
    let (number, unit) = match s.char_indices().last()? {
        (i, 's') => (s.get(..i)?, 1_000.0),
        (i, 'm') => (s.get(..i)?, 60_000.0),
        (i, 'h') => (s.get(..i)?, 3_600_000.0),
        (i, 'd') => (s.get(..i)?, 86_400_000.0),
        _ => (s, 1_000.0),
    };
    let n: f64 = number.parse().ok()?;
    (n.is_finite() && n >= 0.0).then(|| (n * unit).min(1e18) as u64)
}
