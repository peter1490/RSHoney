//! Small programs of the system that intruders run to look around: `tty`, `stty`, `cmp`,
//! `diff`, `fold`, `sysctl`, `shuf`, `factor`, `comm`, `install`, `more`, `whereis` and
//! `ssh`.
//!
//! Every text comes from the dialect. All input is bounded by the line's meter: a run that
//! would cost more ends the line, or is a miss.

use std::collections::{BTreeMap, HashMap};

use minijinja::Value;

use super::builtins::{apply_mode, parse_opts, x1};
use super::engine::{Outcome, ShellEngine};
use super::fs::{FileKind, ShellFs as _, VPath};
use super::octets;
use crate::event::{MissReason, ShellEvent, WriteCause};

/// The differences `diff` works out before it gives up.
const MAX_EDITS: usize = 1_500;
/// The most numbers `shuf` draws from a range, or lines it shuffles.
const MAX_SHUFFLED: usize = 100_000;

impl ShellEngine {
    /// Runs the programs of this module; `None` for any other.
    pub(super) fn system_program(
        &mut self,
        imp: &str,
        name: &str,
        args: &[String],
        stdin: &mut Option<Vec<u8>>,
        tty: bool,
    ) -> Option<Outcome> {
        Some(match imp {
            "tty" => self.b_tty(name, args, stdin.is_some()),
            "stty" => self.b_stty(name, args, stdin.is_some()),
            "cmp" => self.b_cmp(name, args, stdin),
            "diff" => self.b_diff(name, args, stdin),
            "fold" => self.b_fold(name, args, stdin),
            "sysctl" => self.b_sysctl(name, args),
            "shuf" => self.b_shuf(name, args, stdin),
            "factor" => self.b_factor(name, args, stdin),
            "comm" => self.b_comm(name, args, stdin),
            "install" => self.b_install(name, args),
            "more" => self.b_more(name, args, stdin, tty),
            "whereis" => self.b_whereis(name, args),
            "ssh" => self.b_ssh(name, args),
            _ => return None,
        })
    }

    fn unsupported(mut o: Outcome) -> Outcome {
        o.missing = Some(MissReason::UnsupportedArguments);
        // Not 0: with no fallback to answer, silence must not pass for success.
        o.status = o.status.max(1);
        o
    }

    fn b_tty(&mut self, name: &str, args: &[String], piped: bool) -> Outcome {
        let silent = match args {
            [] => false,
            [a] if a == "-s" || a == "--silent" || a == "--quiet" => true,
            [a, ..] => return self.bad_option(name, a),
        };
        let terminal = !piped && self.reads_terminal();
        let mut o = Outcome::default();
        if !silent {
            let key = if terminal { "terminal" } else { "not_a_tty" };
            self.note(&mut o, name, key, BTreeMap::new());
        }
        o.status = i32::from(!terminal);
        o
    }

    fn b_stty(&mut self, name: &str, args: &[String], piped: bool) -> Outcome {
        let mut o = Outcome::default();
        if piped || !self.reads_terminal() {
            self.fail(&mut o, name, "not_a_tty", BTreeMap::new(), 1);
            return o;
        }
        let mut words = args.iter();
        let mut any = false;
        while let Some(word) = words.next() {
            any = true;
            match word.as_str() {
                "size" => {
                    let mut x = x1("rows", self.size.rows);
                    x.insert("cols", Value::from(self.size.cols));
                    self.note(&mut o, name, "size", x);
                }
                "rows" | "cols" | "columns" | "min" | "time" => {
                    let number = words.next().and_then(|n| n.parse::<u16>().ok());
                    match (word.as_str(), number) {
                        ("rows", Some(n)) => self.size.rows = n,
                        ("cols" | "columns", Some(n)) => self.size.cols = n,
                        (_, Some(_)) => {}
                        (_, None) => return Self::unsupported(o),
                    }
                }
                w => {
                    let setting = w.strip_prefix('-').unwrap_or(w);
                    if !matches!(
                        setting,
                        "echo" | "raw" | "cooked" | "sane" | "icanon" | "isig" | "ixon" | "opost"
                    ) {
                        return Self::unsupported(o);
                    }
                }
            }
        }
        // The list of all settings is not emulated.
        if !any {
            return Self::unsupported(o);
        }
        o
    }

    fn b_cmp(&mut self, name: &str, args: &[String], stdin: &mut Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(
            args,
            "sl",
            "",
            &[("silent", 's'), ("quiet", 's'), ("verbose", 'l')],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let (a, b) = match opts.operands.as_slice() {
            [a] => (a.clone(), "-".to_owned()),
            [a, b] => (a.clone(), b.clone()),
            _ => return Self::unsupported(o),
        };
        let silent = opts.has('s');
        let mut data = Vec::new();
        for f in [&a, &b] {
            match self.operand(name, f, stdin, &mut o) {
                Some(d) => data.push(d),
                None => {
                    if silent {
                        o.stderr.clear();
                    }
                    o.status = 2;
                    return o;
                }
            }
        }
        let [x, y] = data.as_slice() else { return o };
        if !self.ctx.meter.work((x.len() + y.len()) as u64 / 64) {
            return o;
        }
        let mut line = 1usize;
        let mut differs = 0usize;
        for (at, (p, q)) in x.iter().zip(y).enumerate() {
            if p != q {
                differs += 1;
                if opts.has('l') && !silent {
                    let row = format!("{:>1} {p:>3o} {q:>3o}\n", at + 1);
                    if !self.ctx.meter.build(row.len()) {
                        break;
                    }
                    o.stdout.extend_from_slice(row.as_bytes());
                    continue;
                }
                if !silent {
                    let mut x = x1("a", a.clone());
                    x.insert("b", Value::from(b.clone()));
                    x.insert("byte", Value::from(at + 1));
                    x.insert("line", Value::from(line));
                    self.note(&mut o, name, "differ", x);
                }
                o.status = 1;
                return o;
            }
            line += usize::from(*p == b'\n');
        }
        if x.len() != y.len() {
            let (short, len) = if x.len() < y.len() {
                (&a, x.len())
            } else {
                (&b, y.len())
            };
            if !silent {
                let mut extra = x1("file", short.clone());
                extra.insert("byte", Value::from(len));
                extra.insert("line", Value::from(line));
                let key = if len == 0 {
                    "eof_empty"
                } else if opts.has('l') {
                    "eof_listing"
                } else {
                    "eof"
                };
                self.say(&mut o, name, key, extra, 1, true, true);
            }
            o.status = 1;
            return o;
        }
        o.status = i32::from(differs > 0);
        o
    }

    fn b_diff(&mut self, name: &str, args: &[String], stdin: &mut Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(
            args,
            "uqsr",
            "",
            &[
                ("unified", 'u'),
                ("brief", 'q'),
                ("report-identical-files", 's'),
                ("recursive", 'r'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let (a, b) = match opts.operands.as_slice() {
            [a, b] => (a.clone(), b.clone()),
            [] => {
                let x = x1("arg", name.to_owned());
                self.fail(&mut o, name, "missing_operand", x, 2);
                return o;
            }
            [a] => {
                let x = x1("arg", a.clone());
                self.fail(&mut o, name, "missing_operand", x, 2);
                return o;
            }
            _ => return Self::unsupported(o),
        };
        let mut data = Vec::new();
        let mut times = Vec::new();
        for f in [&a, &b] {
            let meta = self.path(f).and_then(|p| self.fs.stat(&p));
            // Directories are compared by neither form here.
            if meta.as_ref().is_ok_and(|m| m.kind == FileKind::Dir) {
                o.status = 2;
                return Self::unsupported(o);
            }
            times.push(meta.map_or(0, |m| m.mtime));
            match self.operand(name, f, stdin, &mut o) {
                Some(d) => data.push(d),
                None => {
                    o.status = 2;
                    return o;
                }
            }
        }
        let [x, y] = data.as_slice() else { return o };
        let names = |a: &str, b: &str| {
            let mut extra = x1("a", a.to_owned());
            extra.insert("b", Value::from(b.to_owned()));
            extra
        };
        if x == y {
            if opts.has('s') {
                self.note(&mut o, name, "identical", names(&a, &b));
            }
            return o;
        }
        o.status = 1;
        if opts.has('q') || x.contains(&0) || y.contains(&0) {
            let key = if opts.has('q') { "brief" } else { "binary" };
            self.note(&mut o, name, key, names(&a, &b));
            return o;
        }
        let left: Vec<&[u8]> = x.split_inclusive(|c| *c == b'\n').collect();
        let right: Vec<&[u8]> = y.split_inclusive(|c| *c == b'\n').collect();
        if !self
            .ctx
            .meter
            .build((left.len() + right.len()).saturating_mul(32))
        {
            return o;
        }
        let Some(hunks) = self.changes(&left, &right) else {
            return Self::unsupported(o);
        };
        let Some(marker) = self.text(name, "no_newline", BTreeMap::new()) else {
            return Self::unsupported(o);
        };
        let marker = octets::encode(&marker).into_owned();
        let room = self.output_bound();
        let mut out = Vec::new();
        let line = |out: &mut Vec<u8>, lead: &[u8], text: &[u8]| {
            if out.len() > room {
                return;
            }
            out.extend_from_slice(lead);
            out.extend_from_slice(text);
            if !text.ends_with(b"\n") {
                out.push(b'\n');
                out.extend_from_slice(&marker);
            }
        };
        let get = |v: &[&[u8]], k: usize| v.get(k).copied().unwrap_or_default().to_vec();
        if opts.has('u') {
            for (mark, path, time) in [("---", &a, times.first()), ("+++", &b, times.get(1))] {
                let time = time.copied().unwrap_or_default();
                let mut extra = x1("mark", mark);
                extra.insert("path", Value::from(path.clone()));
                extra.insert("time", Value::from(self.full_time(path, time)));
                self.note(&mut o, name, "unified_header", extra);
            }
            let mut k = 0;
            while let Some(first) = hunks.get(k) {
                // Changes closer than twice the context share a hunk.
                let mut end = k + 1;
                let mut last = first;
                while let Some(next) = hunks.get(end) {
                    if next.a.0.saturating_sub(last.a.1) > 6 {
                        break;
                    }
                    last = next;
                    end += 1;
                }
                let from_a = first.a.0.saturating_sub(3);
                let to_a = (last.a.1 + 3).min(left.len());
                let from_b = first.b.0.saturating_sub(3);
                let to_b = (last.b.1 + 3).min(right.len());
                let span = |from: usize, to: usize| match to - from {
                    0 => format!("{from},0"),
                    1 => format!("{}", from + 1),
                    n => format!("{},{n}", from + 1),
                };
                out.extend_from_slice(
                    format!("@@ -{} +{} @@\n", span(from_a, to_a), span(from_b, to_b)).as_bytes(),
                );
                let mut at = from_a;
                for h in hunks.get(k..end).unwrap_or_default() {
                    for i in at..h.a.0 {
                        line(&mut out, b" ", &get(&left, i));
                    }
                    for i in h.a.0..h.a.1 {
                        line(&mut out, b"-", &get(&left, i));
                    }
                    for i in h.b.0..h.b.1 {
                        line(&mut out, b"+", &get(&right, i));
                    }
                    at = h.a.1;
                }
                for i in at..to_a {
                    line(&mut out, b" ", &get(&left, i));
                }
                k = end;
            }
        } else {
            let span = |(from, to): (usize, usize)| {
                if to <= from + 1 {
                    format!("{}", if to == from { from } else { to })
                } else {
                    format!("{},{to}", from + 1)
                }
            };
            for h in &hunks {
                let kind = match (h.a.1 > h.a.0, h.b.1 > h.b.0) {
                    (true, true) => 'c',
                    (true, false) => 'd',
                    _ => 'a',
                };
                out.extend_from_slice(format!("{}{kind}{}\n", span(h.a), span(h.b)).as_bytes());
                for i in h.a.0..h.a.1 {
                    line(&mut out, b"< ", &get(&left, i));
                }
                if kind == 'c' {
                    out.extend_from_slice(b"---\n");
                }
                for i in h.b.0..h.b.1 {
                    line(&mut out, b"> ", &get(&right, i));
                }
            }
        }
        if self.ctx.meter.build(out.len()) {
            o.stdout.extend(out);
        }
        o
    }

    /// The runs of lines that differ between `a` and `b` (Myers' algorithm), or `None` when
    /// there are too many to work out.
    fn changes(&mut self, a: &[&[u8]], b: &[&[u8]]) -> Option<Vec<Change>> {
        let head = a.iter().zip(b).take_while(|(x, y)| x == y).count();
        let tail = a
            .iter()
            .skip(head)
            .rev()
            .zip(b.iter().skip(head).rev())
            .take_while(|(x, y)| x == y)
            .count();
        let a = a.get(head..a.len() - tail)?;
        let b = b.get(head..b.len() - tail)?;
        let (n, m) = (a.len(), b.len());
        let max = (n + m).min(MAX_EDITS);
        // `v[k]`: how far along `a` the furthest path on diagonal `k` has come.
        let offset = max + 1;
        let mut v = vec![0usize; 2 * max + 3];
        let mut trace: Vec<Vec<usize>> = Vec::new();
        let mut found = None;
        'search: for d in 0..=max {
            if !self.ctx.meter.build((2 * d + 1) * 8) || !self.ctx.meter.work(d as u64 + 8) {
                return None;
            }
            trace.push(v.get(offset - d..=offset + d)?.to_vec());
            let mut k = -(d as isize);
            while k <= d as isize {
                let at = |v: &[usize], k: isize| {
                    v.get(offset.wrapping_add_signed(k)).copied().unwrap_or(0)
                };
                let down = k == -(d as isize) || (k != d as isize && at(&v, k - 1) < at(&v, k + 1));
                let mut x = if down {
                    at(&v, k + 1)
                } else {
                    at(&v, k - 1) + 1
                };
                let mut y = x.checked_add_signed(-k).unwrap_or(0);
                while x < n && y < m && a.get(x) == b.get(y) {
                    x += 1;
                    y += 1;
                }
                *v.get_mut(offset.wrapping_add_signed(k))? = x;
                if x >= n && y >= m {
                    found = Some(d);
                    break 'search;
                }
                k += 2;
            }
        }
        let found = found?;
        // Back along the path, noting each line removed or added.
        let (mut x, mut y) = (n, m);
        let mut edits: Vec<(usize, usize, bool)> = Vec::new();
        for d in (1..=found).rev() {
            let row = trace.get(d)?;
            let k = x as isize - y as isize;
            // The row of step `d` holds diagonals `-d..=d` as they stood after `d - 1`.
            let at = |k: isize| {
                usize::try_from(k + d as isize)
                    .ok()
                    .and_then(|i| row.get(i))
                    .copied()
                    .unwrap_or(0)
            };
            let down = k == -(d as isize) || (k != d as isize && at(k - 1) < at(k + 1));
            let before = if down { k + 1 } else { k - 1 };
            let px = at(before);
            let py = px.checked_add_signed(-before).unwrap_or(0);
            edits.push((px, py, down));
            x = px;
            y = py;
        }
        edits.reverse();
        let mut out: Vec<Change> = Vec::new();
        for (x, y, added) in edits {
            let (x, y) = (x + head, y + head);
            let (dx, dy) = if added { (0, 1) } else { (1, 0) };
            match out.last_mut() {
                Some(c) if c.a.1 == x && c.b.1 == y => {
                    c.a.1 += dx;
                    c.b.1 += dy;
                }
                _ => out.push(Change {
                    a: (x, x + dx),
                    b: (y, y + dy),
                }),
            }
        }
        Some(out)
    }

    /// A time as `diff -u` writes it. The fraction of a second is not kept by the file
    /// system: one is derived from the file, so that it is not forever zero.
    fn full_time(&self, path: &str, mtime: i64) -> String {
        let nanos = path.bytes().fold(mtime.unsigned_abs(), |h, b| {
            h.wrapping_mul(1_099_511_628_211) ^ u64::from(b)
        }) % 1_000_000_000;
        let format = format!("%Y-%m-%d %H:%M:%S.{nanos:09} %z");
        let offset = self.facts.get("tz_offset").and_then(|v| v.as_i64());
        let zone = self.facts.get("tz_name").and_then(|v| v.as_str());
        crate::timefmt::strftime(
            mtime,
            &format,
            offset.unwrap_or(0),
            zone.unwrap_or("UTC"),
            &self.d.dialect.locale,
        )
    }

    fn b_fold(&mut self, name: &str, args: &[String], stdin: &mut Option<Vec<u8>>) -> Outcome {
        // `-80` is the old spelling of `-w 80`.
        let args: Vec<String> = args
            .iter()
            .map(|a| match a.strip_prefix('-') {
                Some(n) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => {
                    format!("-w{n}")
                }
                _ => a.clone(),
            })
            .collect();
        let opts = match parse_opts(
            &args,
            "wsb",
            "w",
            &[("width", 'w'), ("spaces", 's'), ("bytes", 'b')],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let width = match opts.value('w') {
            None => 80,
            Some(v) => match v.parse::<usize>() {
                Ok(w) if w > 0 => w,
                Ok(_) => {
                    self.fail(&mut o, name, "invalid_width", x1("arg", v.to_owned()), 1);
                    return o;
                }
                Err(_) => return Self::unsupported(o),
            },
        };
        let data = self.concat(name, &opts.operands, stdin, &mut o);
        if !self.ctx.meter.work(data.len() as u64 / 4) || !self.ctx.meter.build(data.len() * 2) {
            return o;
        }
        let (spaces, bytes) = (opts.has('s'), opts.has('b'));
        let advance = |column: usize, c: u8| match c {
            _ if bytes => column + 1,
            b'\t' => (column / 8 + 1) * 8,
            b'\r' => 0,
            8 => column.saturating_sub(1),
            _ => column + 1,
        };
        let room = self.output_bound();
        let mut piece: Vec<u8> = Vec::new();
        let mut column = 0usize;
        for c in data {
            if o.stdout.len() > room {
                break;
            }
            if c == b'\n' {
                o.stdout.append(&mut piece);
                o.stdout.push(b'\n');
                column = 0;
                continue;
            }
            loop {
                let next = advance(column, c);
                if next <= width || piece.is_empty() {
                    column = next;
                    break;
                }
                let blank = spaces
                    .then(|| piece.iter().rposition(|b| *b == b' ' || *b == b'\t'))
                    .flatten();
                let rest = match blank {
                    Some(k) => piece.split_off(k + 1),
                    None => Vec::new(),
                };
                o.stdout.append(&mut piece);
                o.stdout.push(b'\n');
                column = rest.iter().fold(0, |at, b| advance(at, *b));
                // Measuring what was carried over is work of its own.
                if !self.ctx.meter.work(rest.len() as u64 / 4) {
                    return o;
                }
                piece = rest;
            }
            piece.push(c);
        }
        o.stdout.append(&mut piece);
        o
    }

    fn b_sysctl(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(
            args,
            "anwqeAX",
            "",
            &[
                ("all", 'a'),
                ("values", 'n'),
                ("write", 'w'),
                ("quiet", 'q'),
                ("ignore", 'e'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let all = ['a', 'A', 'X'].iter().any(|c| opts.has(*c));
        let values = opts.has('n');
        if all {
            let mut stack = vec![VPath::root().join("proc").join("sys")];
            let mut budget = self.ctx.limits.max_tree_entries;
            while let Some(p) = stack.pop() {
                let Ok(m) = self.fs.stat(&p) else { continue };
                if m.kind == FileKind::Dir {
                    let mut list = self.fs.read_dir(&p).unwrap_or_default();
                    if !self.pay_entries(list.len()) || budget < list.len() {
                        break;
                    }
                    budget -= list.len();
                    list.sort_by(|a, b| b.name.cmp(&a.name));
                    stack.extend(list.iter().map(|e| p.join(&e.name)));
                } else {
                    let key = p.components().get(2..).unwrap_or_default().join(".");
                    self.sysctl_show(name, &key, &p, values, &mut o);
                    if self.exhausted() || o.stdout.len() > self.output_bound() {
                        break;
                    }
                }
            }
            return o;
        }
        if opts.operands.is_empty() {
            self.fail(&mut o, name, "usage", BTreeMap::new(), 1);
            return o;
        }
        for operand in &opts.operands {
            let (key, value) = match operand.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (operand.as_str(), None),
            };
            let shown = key.replace('/', ".");
            let path = format!("/proc/sys/{}", shown.replace('.', "/"));
            let found = self
                .path(&path)
                .and_then(|p| self.fs.stat(&p).map(|m| (p, m)));
            let Ok((p, m)) = found else {
                if !opts.has('e') {
                    let x = x1("path", shown.replace('.', "/"));
                    self.fail(&mut o, name, "unknown", x, 1);
                }
                continue;
            };
            if m.kind == FileKind::Dir {
                return Self::unsupported(o);
            }
            if let Some(value) = value {
                let writable = self.user.uid == 0 && m.mode & 0o200 != 0;
                let data = octets::encode(&format!("{value}\n")).into_owned();
                if !writable
                    || self
                        .write_file(&path, &data, false, WriteCause::Redirect)
                        .is_err()
                {
                    self.fail(&mut o, name, "denied", x1("key", shown), 1);
                    continue;
                }
                if opts.has('q') {
                    continue;
                }
            }
            self.sysctl_show(name, &shown, &p, values, &mut o);
        }
        o
    }

    fn sysctl_show(&mut self, name: &str, key: &str, path: &VPath, values: bool, o: &mut Outcome) {
        if !self.pay_read(path) {
            return;
        }
        let Ok(data) = self
            .fs
            .read(path, self.ctx.limits.max_file_bytes.min(65_536))
        else {
            return;
        };
        for line in octets::decode(&data).lines() {
            if values {
                if self.ctx.meter.build(line.len() + 1) {
                    o.stdout.extend_from_slice(&octets::encode(line));
                    o.stdout.push(b'\n');
                }
            } else {
                let mut x = x1("key", key.to_owned());
                x.insert("value", Value::from(line.to_owned()));
                self.note(o, name, "value", x);
            }
        }
    }

    /// A number below `bound` (which is not 0), from the environment's randomness.
    fn random_below(&self, bound: u64) -> u64 {
        let bytes: [u8; 8] = rsh_base::random_array(self.ctx.env.as_ref());
        u64::from_le_bytes(bytes) % bound.max(1)
    }

    fn b_shuf(&mut self, name: &str, args: &[String], stdin: &mut Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(
            args,
            "neirz",
            "ni",
            &[
                ("head-count", 'n'),
                ("echo", 'e'),
                ("input-range", 'i'),
                ("repeat", 'r'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        if opts.has('z') {
            return Self::unsupported(o);
        }
        let count = match opts.value('n').map(str::parse::<u64>) {
            Some(Ok(n)) => Some(usize::try_from(n).unwrap_or(usize::MAX)),
            Some(Err(_)) => return Self::unsupported(o),
            None => None,
        };
        let repeat = opts.has('r');
        let range = match opts.value('i') {
            Some(r) => {
                let ends = r
                    .split_once('-')
                    .and_then(|(a, b)| Some((a.parse::<u64>().ok()?, b.parse::<u64>().ok()?)));
                match ends.and_then(|(a, b)| Some((a, b.checked_add(1)?.checked_sub(a)?))) {
                    Some(r) => Some(r),
                    None => {
                        self.fail(&mut o, name, "bad_range", x1("arg", r.to_owned()), 1);
                        return o;
                    }
                }
            }
            None => None,
        };
        let lines: Vec<Vec<u8>> = if range.is_some() {
            Vec::new()
        } else if opts.has('e') {
            opts.operands
                .iter()
                .map(|a| octets::encode(a).into_owned())
                .collect()
        } else {
            if let Some(extra) = opts.operands.get(1) {
                self.fail(&mut o, name, "extra_operand", x1("arg", extra.clone()), 1);
                return o;
            }
            let data = self.concat(name, &opts.operands, stdin, &mut o);
            if !self.ctx.meter.build(data.len() * 2) {
                return o;
            }
            super::text::lines(&data)
                .into_iter()
                .map(<[u8]>::to_vec)
                .collect()
        };
        let population = range.map_or(lines.len() as u64, |r| r.1);
        if population == 0 {
            return o;
        }
        let wanted = match count {
            Some(n) if repeat => n,
            Some(n) => n.min(usize::try_from(population).unwrap_or(usize::MAX)),
            None if repeat => usize::MAX,
            None => usize::try_from(population).unwrap_or(usize::MAX),
        };
        // A list too long to hold is not emulated; `-r` alone ends at the output bound.
        if wanted > MAX_SHUFFLED && !repeat {
            return Self::unsupported(o);
        }
        if !self.ctx.meter.work(wanted.min(MAX_SHUFFLED) as u64 * 4)
            || !self.ctx.meter.build(wanted.min(MAX_SHUFFLED) * 32)
        {
            return o;
        }
        let room = self.output_bound();
        // Fisher-Yates, keeping only the places that have moved.
        let mut moved: HashMap<u64, u64> = HashMap::new();
        for k in 0..wanted {
            let at = if repeat {
                self.random_below(population)
            } else {
                let k = k as u64;
                let j = k + self.random_below(population - k);
                let taken = moved.get(&j).copied().unwrap_or(j);
                let here = moved.get(&k).copied().unwrap_or(k);
                moved.insert(j, here);
                taken
            };
            match range {
                Some((low, _)) => o
                    .stdout
                    .extend_from_slice(low.saturating_add(at).to_string().as_bytes()),
                None => {
                    let line = usize::try_from(at).ok().and_then(|i| lines.get(i));
                    o.stdout
                        .extend_from_slice(line.map(Vec::as_slice).unwrap_or_default());
                }
            }
            o.stdout.push(b'\n');
            if o.stdout.len() > room {
                break;
            }
            if repeat && !self.ctx.meter.work(8) {
                break;
            }
        }
        o
    }

    fn b_factor(&mut self, name: &str, args: &[String], stdin: &mut Option<Vec<u8>>) -> Outcome {
        let mut o = Outcome::default();
        if let Some(a) = args.iter().find(|a| a.len() > 1 && a.starts_with('-')) {
            return self.bad_option(name, a);
        }
        let numbers: Vec<String> = if args.is_empty() {
            let data = self.concat(name, &[], stdin, &mut o);
            if !self.ctx.meter.build(data.len() * 2) {
                return o;
            }
            octets::decode(&data)
                .split_whitespace()
                .take(10_000)
                .map(str::to_owned)
                .collect()
        } else {
            args.to_vec()
        };
        for text in numbers {
            let digits = text.strip_prefix('+').unwrap_or(&text);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                self.fail(&mut o, name, "invalid", x1("arg", text.clone()), 1);
                continue;
            }
            // Larger numbers than these are beyond the emulation.
            let Ok(n) = digits.parse::<u64>() else {
                return Self::unsupported(o);
            };
            if !self.ctx.meter.work(20_000) || o.stdout.len() > self.output_bound() {
                break;
            }
            // The search is paid for as it goes: a large semiprime takes far longer than
            // its few digits suggest.
            let meter = &self.ctx.meter;
            let Some(primes) = prime_factors(n, &mut |w| meter.work(w)) else {
                break;
            };
            let mut row = format!("{n}:");
            for p in primes {
                row.push_str(&format!(" {p}"));
            }
            row.push('\n');
            o.stdout.extend_from_slice(row.as_bytes());
        }
        o
    }

    fn b_comm(&mut self, name: &str, args: &[String], stdin: &mut Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(args, "123", "", &[]) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let (a, b) = match opts.operands.as_slice() {
            [a, b] => (a.clone(), b.clone()),
            [a] => {
                self.fail(&mut o, name, "missing_operand", x1("arg", a.clone()), 1);
                return o;
            }
            _ => return Self::unsupported(o),
        };
        let mut data = Vec::new();
        for f in [&a, &b] {
            match self.operand(name, f, stdin, &mut o) {
                Some(d) => data.push(d),
                None => return o,
            }
        }
        let [x, y] = data.as_slice() else { return o };
        if !self.ctx.meter.work((x.len() + y.len()) as u64 / 4)
            || !self.ctx.meter.build((x.len() + y.len()).saturating_mul(24))
        {
            return o;
        }
        let (x, y) = (super::text::lines(x), super::text::lines(y));
        // Its complaint about unsorted input is not emulated.
        if !x.is_sorted() || !y.is_sorted() {
            return Self::unsupported(o);
        }
        let (mut i, mut j) = (0, 0);
        while i < x.len() || j < y.len() {
            let order = match (x.get(i), y.get(j)) {
                (Some(p), Some(q)) => p.cmp(q),
                (Some(_), None) => std::cmp::Ordering::Less,
                _ => std::cmp::Ordering::Greater,
            };
            let (column, line) = match order {
                std::cmp::Ordering::Less => ('1', x.get(i)),
                std::cmp::Ordering::Greater => ('2', y.get(j)),
                std::cmp::Ordering::Equal => ('3', x.get(i)),
            };
            i += usize::from(order.is_le());
            j += usize::from(order.is_ge());
            if opts.has(column) {
                continue;
            }
            // A tab for each column shown to the left.
            for left in ['1', '2'] {
                if left < column && !opts.has(left) {
                    o.stdout.push(b'\t');
                }
            }
            o.stdout
                .extend_from_slice(line.copied().unwrap_or_default());
            o.stdout.push(b'\n');
        }
        o
    }

    fn b_install(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(
            args,
            "dDmv",
            "m",
            &[("directory", 'd'), ("mode", 'm'), ("verbose", 'v')],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        if opts.has('v') {
            return Self::unsupported(o);
        }
        let mode = match opts.value('m') {
            Some(m) => match apply_mode(m, 0, 0, false) {
                Some(m) => m,
                None => return Self::unsupported(o),
            },
            None => 0o755,
        };
        if opts.has('d') {
            for f in &opts.operands {
                let Ok(p) = self.path(f) else {
                    return Self::unsupported(o);
                };
                if let Err(e) = self.make_directories(&p) {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    continue;
                }
                let _ = self.fs.set_mode(&p, mode);
            }
            return o;
        }
        let (src, dest) = match opts.operands.as_slice() {
            [src, dest] => (src.clone(), dest.clone()),
            [src] => {
                self.fail(&mut o, name, "missing_operand", x1("arg", src.clone()), 1);
                return o;
            }
            _ => return Self::unsupported(o),
        };
        let data = match self.read_file(&src) {
            Ok(d) => d,
            Err(e) => {
                self.fail_path(&mut o, name, e.key(), &src, 1);
                return o;
            }
        };
        let target = self.dest_path(&src, &dest).and_then(|d| {
            if opts.has('D') {
                self.make_directories(&d.parent())?;
            }
            self.write_file(&d.to_string(), &data, false, WriteCause::Copy)
        });
        match target {
            Ok(d) => {
                let _ = self.fs.set_mode(&d, mode);
            }
            Err(e) => self.fail_path(&mut o, name, e.key(), &dest, 1),
        }
        o
    }

    /// Makes `path` and whatever of its parents is missing.
    fn make_directories(&mut self, path: &VPath) -> Result<(), super::fs::FsError> {
        let mut at = VPath::root();
        for c in path.components() {
            at = at.join(c);
            if !self.ctx.meter.work(64) {
                return Ok(());
            }
            if self.fs.stat(&at).is_ok() {
                continue;
            }
            self.parent_writable(&at)?;
            let who = self.creator(0o777);
            self.fs.mkdir(&at, who)?;
            self.ctx.emit(ShellEvent::FileWritten {
                path: at.to_string(),
                bytes: 0,
                sha256: String::new(),
                cause: WriteCause::Mkdir,
            });
        }
        Ok(())
    }

    fn b_more(
        &mut self,
        name: &str,
        args: &[String],
        stdin: &mut Option<Vec<u8>>,
        tty: bool,
    ) -> Outcome {
        let mut o = Outcome::default();
        if let Some(a) = args.iter().find(|a| a.len() > 1 && a.starts_with('-')) {
            return self.bad_option(name, a);
        }
        if args.is_empty() {
            o.stdout = self.concat(name, &[], stdin, &mut o);
            return o;
        }
        let headed = !tty || args.len() > 1;
        for f in args {
            let data = match self.read_file(f) {
                Ok(d) => d,
                Err(_) => {
                    // `more` goes on, and succeeds.
                    self.note(&mut o, name, "cannot_open", x1("path", f.clone()));
                    continue;
                }
            };
            if headed {
                self.note(&mut o, name, "header", x1("path", f.clone()));
            }
            if !self.ctx.meter.build(data.len()) || o.stdout.len() > self.output_bound() {
                break;
            }
            o.stdout.extend(data);
        }
        o
    }

    fn b_whereis(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let mut wanted = Vec::new();
        for a in args {
            match a.as_str() {
                "-b" => {}
                a if a.starts_with('-') => return Self::unsupported(o),
                a => wanted.push(a),
            }
        }
        if wanted.is_empty() {
            self.fail(&mut o, name, "usage", BTreeMap::new(), 1);
            return o;
        }
        let dirs: Vec<String> = self.d.dialect.bin_dirs.clone();
        for w in wanted.into_iter().take(64) {
            // Each place once, however many names lead to it.
            let mut seen: Vec<u64> = Vec::new();
            let mut row = format!("{w}:");
            let places = dirs.iter().map(String::as_str).chain([
                "/etc",
                "/usr/lib",
                "/usr/include",
                "/usr/share",
            ]);
            for dir in places.take(32) {
                if w.contains('/') || !self.ctx.meter.work(64 + w.len() as u64 / 8) {
                    break;
                }
                let full = format!("{}/{w}", dir.trim_end_matches('/'));
                let Ok(m) = self.path(&full).and_then(|p| self.fs.stat(&p)) else {
                    continue;
                };
                if !seen.contains(&m.inode) {
                    seen.push(m.inode);
                    // A merged `/usr`: the path is named as the program is installed.
                    let shown = if dir == "/bin" || dir == "/sbin" {
                        format!("/usr{full}")
                    } else {
                        full
                    };
                    row.push(' ');
                    row.push_str(&shown);
                }
            }
            row.push('\n');
            if !self.ctx.meter.build(row.len()) {
                break;
            }
            o.stdout.extend_from_slice(&octets::encode(&row));
        }
        o
    }

    /// `ssh`: nothing is ever connected to. A host answers that no one listens there, and a
    /// name that it cannot be found.
    fn b_ssh(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let mut port = "22".to_owned();
        let mut destination = None;
        let mut i = 0;
        while let Some(a) = args.get(i) {
            i += 1;
            let Some(cluster) = a.strip_prefix('-').filter(|c| !c.is_empty()) else {
                destination = Some(a.clone());
                break;
            };
            for (k, c) in cluster.char_indices() {
                if c == 'V' {
                    self.say(&mut o, name, "version", BTreeMap::new(), 0, true, true);
                    return o;
                }
                if "bcDEeFIiJLlmOoPpRSWw".contains(c) {
                    let rest = cluster.get(k + 1..).unwrap_or_default();
                    let value = if rest.is_empty() {
                        i += 1;
                        args.get(i - 1).cloned()
                    } else {
                        Some(rest.to_owned())
                    };
                    if c == 'p'
                        && let Some(v) = value
                    {
                        port = v;
                    }
                    break;
                }
                if !"46AaCfGgKkMNnqsTtvXxYy".contains(c) {
                    return Self::unsupported(o);
                }
            }
        }
        let Some(destination) = destination else {
            self.fail(&mut o, name, "usage", BTreeMap::new(), 255);
            return o;
        };
        let url = destination.strip_prefix("ssh://");
        let host = url.unwrap_or(&destination);
        let host = host.rsplit_once('@').map_or(host, |h| h.1);
        let host = match url.and(host.rsplit_once(':')) {
            Some((h, p)) => {
                port = p.trim_end_matches('/').to_owned();
                h
            }
            None => host.trim_end_matches('/'),
        };
        let address = host == "localhost" || host.parse::<std::net::IpAddr>().is_ok();
        let key = if address { "connect" } else { "unresolved" };
        let mut x = x1("host", host.to_owned());
        x.insert("port", Value::from(port));
        self.fail(&mut o, name, key, x, 255);
        o
    }
}

/// Lines `a` of the first file that stand where lines `b` of the second do.
struct Change {
    a: (usize, usize),
    b: (usize, usize),
}

/// The prime factors of `n` in ascending order. `pay` is charged work units for the search
/// and says whether it may go on; `None` when it may not, or when nothing was found.
fn prime_factors(mut n: u64, pay: &mut impl FnMut(u64) -> bool) -> Option<Vec<u64>> {
    let mut out = Vec::new();
    for p in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        while n > 1 && n.is_multiple_of(p) {
            out.push(p);
            n /= p;
        }
    }
    let mut rest = vec![n];
    while let Some(m) = rest.pop() {
        if m < 2 {
            continue;
        }
        if is_prime(m) {
            out.push(m);
            continue;
        }
        let d = divisor(m, pay)?;
        rest.push(d);
        rest.push(m / d);
    }
    out.sort_unstable();
    Some(out)
}

fn times(a: u64, b: u64, n: u64) -> u64 {
    // The remainder is below `n`, so it fits.
    ((u128::from(a) * u128::from(b)) % u128::from(n.max(1))) as u64
}

fn power(mut base: u64, mut exponent: u64, n: u64) -> u64 {
    let mut out = 1;
    while exponent > 0 {
        if exponent & 1 == 1 {
            out = times(out, base, n);
        }
        base = times(base, base, n);
        exponent >>= 1;
    }
    out
}

/// Miller-Rabin with bases that decide every 64-bit number.
fn is_prime(n: u64) -> bool {
    if n < 41 {
        return [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37].contains(&n);
    }
    let shift = (n - 1).trailing_zeros();
    let odd = (n - 1) >> shift;
    [2u64, 325, 9_375, 28_178, 450_775, 9_780_504, 1_795_265_022]
        .iter()
        .all(|base| {
            let base = base % n;
            if base == 0 {
                return true;
            }
            let mut x = power(base, odd, n);
            if x == 1 || x == n - 1 {
                return true;
            }
            for _ in 1..shift {
                x = times(x, x, n);
                if x == n - 1 {
                    return true;
                }
            }
            false
        })
}

/// Rounds of the search for a divisor that are paid for at once, and the work units of one
/// round (three multiplications modulo `n` and a greatest common divisor).
const RHO_BATCH: u32 = 128;
const RHO_ROUND_WORK: u64 = 64;

/// A divisor of the composite, odd `n` other than 1 and itself (Pollard's rho), paid for
/// batch by batch through `pay`.
fn divisor(n: u64, pay: &mut impl FnMut(u64) -> bool) -> Option<u64> {
    let gcd = |mut a: u64, mut b: u64| {
        while b != 0 {
            (a, b) = (b, a % b);
        }
        a
    };
    for c in 1..64u64 {
        let step = |x: u64| {
            let sq = times(x, x, n);
            ((u128::from(sq) + u128::from(c)) % u128::from(n.max(1))) as u64
        };
        let (mut x, mut y) = (2u64, 2u64);
        for round in 0..200_000u32 {
            if round.is_multiple_of(RHO_BATCH) && !pay(u64::from(RHO_BATCH) * RHO_ROUND_WORK) {
                return None;
            }
            x = step(x);
            y = step(step(y));
            let d = gcd(x.abs_diff(y), n);
            if d == n {
                break;
            }
            if d > 1 {
                return Some(d);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn factors_of(n: u64) -> Vec<u64> {
        prime_factors(n, &mut |_| true).expect("the search is unlimited")
    }

    #[test]
    fn factors() {
        assert_eq!(factors_of(0), Vec::<u64>::new());
        assert_eq!(factors_of(1), Vec::<u64>::new());
        assert_eq!(factors_of(12), vec![2, 2, 3]);
        assert_eq!(
            factors_of(u64::MAX),
            vec![3, 5, 17, 257, 641, 65_537, 6_700_417]
        );
        // The square of the largest prime below 2^32, and the largest 64-bit prime.
        assert_eq!(
            factors_of(4_294_967_291 * 4_294_967_291),
            vec![4_294_967_291; 2]
        );
        assert_eq!(
            factors_of(18_446_744_073_709_551_557),
            vec![18_446_744_073_709_551_557]
        );
        // A search that may not be paid for ends, rather than go on.
        assert_eq!(
            prime_factors(4_294_967_291 * 4_294_967_279, &mut |_| false),
            None
        );
    }

    proptest::proptest! {
        #[test]
        fn any_number_is_the_product_of_its_prime_factors(n in proptest::prelude::any::<u64>()) {
            let factors = factors_of(n);
            if n > 1 {
                proptest::prop_assert_eq!(factors.iter().product::<u64>(), n);
                proptest::prop_assert!(factors.iter().all(|p| is_prime(*p)));
            } else {
                proptest::prop_assert!(factors.is_empty());
            }
        }
    }
}
