//! Built-ins that report on the host the persona describes: identity, kernel, memory, disks,
//! processes and logins. Nothing is read from or asked of the machine the emulator runs on:
//! what they print comes from the persona's facts and from the virtual `/proc`, laid out as
//! the dialect's options and texts say.

use super::fs::ShellFs as _;
use std::collections::BTreeMap;

use serde_json::Value as Json;

use super::builtins::x1;
use super::engine::{Outcome, PwEntry, ShellEngine};
use super::fs::{FileKind, VPath};
use crate::event::{MissReason, ShellEvent};
use crate::template::to_value;
use crate::timefmt;

/// Rows of the process, socket and filesystem tables a persona may give.
const MAX_ROWS: usize = 4096;
/// Bytes of a `/proc` file read for a report.
const MAX_PROC: usize = 1 << 20;

/// A process of the persona's table, or of the session itself.
#[derive(Clone, Debug, Default)]
pub(super) struct Process {
    pub pid: u64,
    pub ppid: u64,
    pub user: String,
    pub tty: String,
    pub stat: String,
    pub start: String,
    pub time: u64,
    pub vsz: u64,
    pub rss: u64,
    pub cpu: String,
    pub mem: String,
    pub comm: String,
    pub args: String,
}

/// Flags of a command line: the letters, the long options and the operands.
pub(super) struct Parsed {
    pub flags: Vec<char>,
    pub longs: Vec<String>,
    pub values: BTreeMap<char, String>,
    pub operands: Vec<String>,
}

impl Parsed {
    pub(super) fn has(&self, c: char) -> bool {
        self.flags.contains(&c)
    }
}

/// Splits `args` into flags and operands; the letters in `with_value` take one.
pub(super) fn parse(args: &[String], with_value: &str) -> Parsed {
    let mut p = Parsed {
        flags: Vec::new(),
        longs: Vec::new(),
        values: BTreeMap::new(),
        operands: Vec::new(),
    };
    let mut it = args.iter().take(MAX_ROWS);
    let mut rest = false;
    while let Some(a) = it.next() {
        if rest || a == "-" || !a.starts_with('-') {
            p.operands.push(a.clone());
        } else if a == "--" {
            rest = true;
        } else if let Some(long) = a.strip_prefix("--") {
            p.longs.push(long.to_owned());
        } else {
            let letters = a.get(1..).unwrap_or_default();
            for (i, c) in letters.char_indices() {
                p.flags.push(c);
                if with_value.contains(c) {
                    let attached = letters.get(i + c.len_utf8()..).unwrap_or_default();
                    let v = if attached.is_empty() {
                        it.next().cloned().unwrap_or_default()
                    } else {
                        attached.to_owned()
                    };
                    p.values.insert(c, v);
                    break;
                }
            }
        }
    }
    p
}

fn str_of<'a>(v: &'a Json, key: &str) -> &'a str {
    v.get(key).and_then(Json::as_str).unwrap_or_default()
}

fn num_of(v: &Json, key: &str) -> u64 {
    v.get(key).and_then(Json::as_u64).unwrap_or(0)
}

/// `1.5G`, `12K`, `0`: 1024-based, one decimal under ten, rounded up (GNU `df -h`, `du -h`).
pub(super) fn human_up(bytes: u64) -> String {
    const UNITS: [&str; 7] = ["", "K", "M", "G", "T", "P", "E"];
    let mut v = bytes as f64;
    let mut unit = 0usize;
    while v >= 1024.0 && unit + 1 < UNITS.len() {
        v /= 1024.0;
        unit += 1;
    }
    let suffix = UNITS.get(unit).copied().unwrap_or_default();
    if unit == 0 {
        return format!("{bytes}{suffix}");
    }
    let tenths = (v * 10.0).ceil() / 10.0;
    if tenths < 10.0 {
        format!("{tenths:.1}{suffix}")
    } else {
        format!("{:.0}{suffix}", v.ceil())
    }
}

/// BusyBox's `make_human_readable_str` from KiB: one decimal, rounded to nearest, `0` bare.
pub(super) fn human_busybox(kib: u64) -> String {
    const UNITS: [char; 5] = ['K', 'M', 'G', 'T', 'P'];
    if kib == 0 {
        return "0".to_owned();
    }
    let mut v = kib as f64;
    let mut unit = 0usize;
    while v >= 1024.0 && unit + 1 < UNITS.len() {
        v /= 1024.0;
        unit += 1;
    }
    format!("{v:.1}{}", UNITS.get(unit).copied().unwrap_or('K'))
}

/// procps `free -h`: at most four characters and an `i`.
fn human_free(kib: u64) -> String {
    const UNITS: [char; 5] = ['K', 'M', 'G', 'T', 'P'];
    if kib == 0 {
        return "0B".to_owned();
    }
    let mut v = kib as f64;
    for unit in UNITS {
        let tenth = format!("{v:.1}{unit}");
        if tenth.len() <= 4 {
            return format!("{tenth}i");
        }
        let whole = format!("{}{unit}", v as u64);
        if whole.len() <= 4 {
            return format!("{whole}i");
        }
        v /= 1024.0;
    }
    format!("{}Ei", v as u64)
}

/// `up` as procps prints it: `4 days,  3:00`, ` 7:21`, `15 min`.
fn up_text(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs / 3600) % 24;
    let mins = (secs / 60) % 60;
    let mut s = String::new();
    if days > 0 {
        s.push_str(&format!("{days} day{}, ", if days == 1 { "" } else { "s" }));
    }
    if hours > 0 {
        s.push_str(&format!("{hours:>2}:{mins:02}"));
    } else {
        s.push_str(&format!("{mins} min"));
    }
    s
}

fn pretty_uptime(secs: u64) -> String {
    let plural = |n: u64, w: &str| format!("{n} {w}{}", if n == 1 { "" } else { "s" });
    let mut parts = Vec::new();
    let weeks = secs / 604_800;
    let days = (secs / 86_400) % 7;
    let hours = (secs / 3600) % 24;
    let mins = (secs / 60) % 60;
    if weeks > 0 {
        parts.push(plural(weeks, "week"));
    }
    if days > 0 {
        parts.push(plural(days, "day"));
    }
    if hours > 0 {
        parts.push(plural(hours, "hour"));
    }
    parts.push(plural(mins, "minute"));
    format!("up {}", parts.join(", "))
}

/// Left-aligned in `w` columns.
fn left(s: &str, w: usize) -> String {
    format!("{s:<w$}")
}

fn right(s: &str, w: usize) -> String {
    format!("{s:>w$}")
}

impl ShellEngine {
    /// A setting of a built-in that is a word (`ps.style`).
    pub(super) fn opt_str(&self, cmd: &str, key: &str) -> Option<String> {
        self.d
            .option(cmd, key)
            .and_then(Json::as_str)
            .map(str::to_owned)
    }

    fn busybox_style(&self, cmd: &str) -> bool {
        self.opt_str(cmd, "style").as_deref() == Some("busybox")
    }

    /// Whether the locale of the shell reads text as UTF-8.
    pub(super) fn utf8_locale(&self) -> bool {
        ["LC_ALL", "LC_CTYPE", "LANG"]
            .iter()
            .filter_map(|k| self.vars.get(k))
            .find(|v| !v.is_empty())
            .is_some_and(|v| {
                let v = v.to_ascii_lowercase();
                v.ends_with("utf-8") || v.ends_with("utf8")
            })
    }

    /// A string of the persona's facts.
    pub(super) fn fact(&self, key: &str) -> Option<String> {
        self.facts
            .get(key)
            .and_then(Json::as_str)
            .map(str::to_owned)
    }

    fn fact_rows(&self, key: &str) -> Vec<Json> {
        self.facts
            .get(key)
            .and_then(Json::as_array)
            .map(|a| a.iter().take(MAX_ROWS).cloned().collect())
            .unwrap_or_default()
    }

    /// A virtual file read for a report: no event, the line pays.
    pub(super) fn report_file(&self, path: &str) -> Option<String> {
        let p = self.path(path).ok()?;
        if !self.pay_read(&p) {
            return None;
        }
        let data = self.fs.read(&p, MAX_PROC).ok()?;
        Some(String::from_utf8_lossy(&data).into_owned())
    }

    /// The first option the dialect does not take for `name`: `flags` lists the letters.
    pub(super) fn refused_flag(&self, name: &str, p: &Parsed, known: &str) -> Option<Outcome> {
        let accepted = self
            .opt_str(name, "flags")
            .unwrap_or_else(|| known.to_owned());
        let bad = p
            .flags
            .iter()
            .find(|c| !accepted.contains(**c))
            .map(|c| format!("-{c}"))
            .or_else(|| {
                p.longs
                    .iter()
                    .find(|l| l.as_str() != "help" && l.as_str() != "version")
                    .map(|l| format!("--{l}"))
            })?;
        Some(self.bad_option(name, &bad))
    }

    /// `--help` and `--version`: the dialect's captured text, else a miss.
    pub(super) fn help_or_version(&self, name: &str, p: &Parsed) -> Option<Outcome> {
        let which = p
            .longs
            .iter()
            .find(|l| l.as_str() == "help" || l.as_str() == "version")?;
        let mut o = Outcome::default();
        match self.text(name, which, BTreeMap::new()) {
            Some(t) => o.stdout = super::octets::encode(&t).into_owned(),
            None => o.missing = Some(MissReason::UnsupportedArguments),
        }
        Some(o)
    }

    pub(super) fn b_uname(&self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        const ORDER: &str = "snrvmpio";
        let mut longs = Vec::new();
        for l in &p.longs {
            let c = match l.as_str() {
                "all" => 'a',
                "kernel-name" => 's',
                "nodename" => 'n',
                "kernel-release" => 'r',
                "kernel-version" => 'v',
                "machine" => 'm',
                "processor" => 'p',
                "hardware-platform" => 'i',
                "operating-system" => 'o',
                _ => return self.bad_option(name, &format!("--{l}")),
            };
            longs.push(c);
        }
        let accepted = self
            .opt_str(name, "flags")
            .unwrap_or_else(|| "asnrvmpio".into());
        if let Some(c) = p.flags.iter().find(|c| !accepted.contains(**c)) {
            return self.bad_option(name, &format!("-{c}"));
        }
        let chosen: Vec<char> = p.flags.iter().copied().chain(longs).collect();
        if !p.operands.is_empty() {
            let mut o = Outcome::default();
            self.say(
                &mut o,
                name,
                "extra_operand",
                x1("arg", p.operands.first().cloned().unwrap_or_default()),
                1,
                true,
                true,
            );
            return o;
        }
        let all = chosen.contains(&'a');
        let value = |c: char| -> String {
            match c {
                's' => self.fact("kernel_name").unwrap_or_else(|| "Linux".into()),
                'n' => self.hostname(),
                'r' => self.fact("kernel").unwrap_or_default(),
                'v' => self.fact("kernel_version").unwrap_or_default(),
                'm' => self.fact("machine").unwrap_or_default(),
                'p' => self.fact("processor").unwrap_or_else(|| "unknown".into()),
                'i' => self
                    .fact("hardware_platform")
                    .unwrap_or_else(|| "unknown".into()),
                _ => self
                    .fact("operating_system")
                    .unwrap_or_else(|| "GNU/Linux".into()),
            }
        };
        let mut words = Vec::new();
        for c in ORDER.chars() {
            let wanted = chosen.contains(&c) || (chosen.is_empty() && c == 's') || all;
            if !wanted {
                continue;
            }
            let v = value(c);
            // `-a` leaves out a processor and platform that are not known.
            if all && matches!(c, 'p' | 'i') && v == "unknown" && !chosen.contains(&c) {
                continue;
            }
            words.push(v);
        }
        Outcome::ok(super::octets::encode(&format!("{}\n", words.join(" "))).into_owned())
    }

    pub(super) fn b_whoami(&self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        if let Some(o) = self.refused_flag(name, &p, "") {
            return o;
        }
        Outcome::ok(format!("{}\n", self.user.name).into_bytes())
    }

    fn account(&self, who: &str) -> Option<PwEntry> {
        self.passwd
            .iter()
            .find(|u| u.name == who)
            .or_else(|| {
                let uid: u32 = who.parse().ok()?;
                self.passwd.iter().find(|u| u.uid == uid)
            })
            .cloned()
    }

    fn group_label(&self, gid: u32) -> String {
        self.groups
            .iter()
            .find(|g| g.gid == gid)
            .map_or_else(|| gid.to_string(), |g| g.name.clone())
    }

    fn gids_of(&self, u: &PwEntry) -> Vec<u32> {
        let mut ids = vec![u.gid];
        ids.extend(
            self.groups_of(&u.name, u.gid)
                .iter()
                .map(|g| g.gid)
                .filter(|g| *g != u.gid),
        );
        ids
    }

    fn id_line(&self, u: &PwEntry) -> String {
        let gids = self.gids_of(u);
        let listed: Vec<String> = gids
            .iter()
            .map(|g| format!("{g}({})", self.group_label(*g)))
            .collect();
        format!(
            "uid={}({}) gid={}({}) groups={}",
            u.uid,
            u.name,
            u.gid,
            self.group_label(u.gid),
            listed.join(",")
        )
    }

    pub(super) fn b_id(&self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        if let Some(o) = self.refused_flag(name, &p, "ugGnr") {
            return o;
        }
        let mut o = Outcome::default();
        let who = match p.operands.first() {
            None => self.user.clone(),
            Some(n) => match self.account(n) {
                Some(u) => u,
                None => {
                    self.say(
                        &mut o,
                        name,
                        "no_such_user",
                        x1("user_arg", n.clone()),
                        1,
                        true,
                        true,
                    );
                    return o;
                }
            },
        };
        let names = p.has('n');
        let line = if p.has('u') {
            if names {
                who.name.clone()
            } else {
                who.uid.to_string()
            }
        } else if p.has('g') {
            if names {
                self.group_label(who.gid)
            } else {
                who.gid.to_string()
            }
        } else if p.has('G') {
            self.gids_of(&who)
                .iter()
                .map(|g| {
                    if names {
                        self.group_label(*g)
                    } else {
                        g.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            self.id_line(&who)
        };
        o.stdout = format!("{line}\n").into_bytes();
        o
    }

    pub(super) fn b_groups(&self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "");
        if let Some(o) = self.refused_flag(name, &p, "") {
            return o;
        }
        let mut o = Outcome::default();
        let names = |u: &PwEntry| {
            self.gids_of(u)
                .iter()
                .map(|g| self.group_label(*g))
                .collect::<Vec<_>>()
                .join(" ")
        };
        if p.operands.is_empty() {
            o.stdout = format!("{}\n", names(&self.user)).into_bytes();
            return o;
        }
        // BusyBox names the groups alone; coreutils says whose they are.
        let plain = self.d.option(name, "plain").and_then(Json::as_bool) == Some(true);
        for who in p.operands.iter().take(64) {
            match self.account(who) {
                Some(u) => {
                    let label = if plain {
                        String::new()
                    } else {
                        format!("{who} : ")
                    };
                    o.stdout
                        .extend_from_slice(format!("{label}{}\n", names(&u)).as_bytes());
                }
                None => self.say(
                    &mut o,
                    name,
                    "no_such_user",
                    x1("user_arg", who.clone()),
                    1,
                    true,
                    true,
                ),
            }
        }
        o
    }

    pub(super) fn b_hostname(&self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "F");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        if let Some(o) = self.refused_flag(name, &p, "sfdiIF") {
            return o;
        }
        if !p.operands.is_empty() || p.values.contains_key(&'F') {
            // Renaming the host is not emulated.
            return Outcome {
                missing: Some(MissReason::UnsupportedArguments),
                ..Outcome::default()
            };
        }
        let host = self.hostname();
        let domain = self.fact("domain");
        let line = if p.has('I') {
            let mut ips = String::new();
            for i in self.fact_rows("interfaces") {
                if i.get("loopback").and_then(Json::as_bool).unwrap_or(false) {
                    continue;
                }
                for a in i.get("inet").and_then(Json::as_array).into_iter().flatten() {
                    ips.push_str(str_of(a, "addr"));
                    ips.push(' ');
                }
            }
            ips
        } else if p.has('i') {
            self.fact("host_ip").unwrap_or_else(|| "127.0.1.1".into())
        } else if p.has('f') {
            self.fact("fqdn").unwrap_or_else(|| match &domain {
                Some(d) => format!("{host}.{d}"),
                None => host.clone(),
            })
        } else if p.has('d') {
            domain.unwrap_or_default()
        } else if p.has('s') {
            host.split('.').next().unwrap_or_default().to_owned()
        } else {
            host
        };
        Outcome::ok(super::octets::encode(&format!("{line}\n")).into_owned())
    }

    /// Processors the virtual `/proc/cpuinfo` lists.
    fn processors(&self) -> u64 {
        let n = self.report_file("/proc/cpuinfo").map_or(0, |t| {
            t.lines()
                .filter(|l| l.split(':').next().is_some_and(|k| k.trim() == "processor"))
                .count() as u64
        });
        n.max(1)
    }

    /// `getconf NAME`: the dialect's values; the processor counts come from the machine.
    pub(super) fn b_getconf(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let Some(variable) = args.iter().find(|a| !a.starts_with('-')).cloned() else {
            self.say(&mut o, name, "usage", BTreeMap::new(), 2, true, true);
            return o;
        };
        let value = if matches!(variable.as_str(), "_NPROCESSORS_ONLN" | "_NPROCESSORS_CONF") {
            Some(self.processors().to_string())
        } else {
            self.d
                .option(name, "values")
                .and_then(|v| v.get(&variable))
                .and_then(Json::as_str)
                .map(str::to_owned)
        };
        match value {
            Some(v) => o.stdout = format!("{v}\n").into_bytes(),
            None => {
                self.say(
                    &mut o,
                    name,
                    "unrecognized",
                    x1("arg", variable),
                    2,
                    true,
                    true,
                );
                o.missing = Some(MissReason::UnsupportedArguments);
            }
        }
        o
    }

    pub(super) fn b_nproc(&self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        let mut ignore = 0;
        for l in &p.longs {
            match l.split_once('=') {
                Some(("ignore", n)) => ignore = n.parse().unwrap_or(0),
                _ if l == "all" => {}
                _ => return self.bad_option(name, &format!("--{l}")),
            }
        }
        if let Some(c) = p.flags.first() {
            return self.bad_option(name, &format!("-{c}"));
        }
        let n = self.processors().saturating_sub(ignore).max(1);
        Outcome::ok(format!("{n}\n").into_bytes())
    }

    fn meminfo(&self) -> BTreeMap<String, u64> {
        let mut m = BTreeMap::new();
        for line in self
            .report_file("/proc/meminfo")
            .unwrap_or_default()
            .lines()
            .take(256)
        {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let n = v.split_whitespace().next().and_then(|n| n.parse().ok());
            if let Some(n) = n {
                m.insert(k.trim().to_owned(), n);
            }
        }
        m
    }

    pub(super) fn b_free(&self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "sc");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        let human = p.has('h') || p.longs.iter().any(|l| l == "human");
        let known = "bkmghtwls c";
        if let Some(c) = p.flags.iter().find(|c| !known.contains(**c)) {
            return self.bad_option(name, &format!("-{c}"));
        }
        let m = self.meminfo();
        let get = |k: &str| m.get(k).copied().unwrap_or(0);
        let total = get("MemTotal");
        let cache = get("Buffers")
            .saturating_add(get("Cached"))
            .saturating_add(get("SReclaimable"));
        let free = get("MemFree");
        let used = match self.opt_str(name, "used").as_deref() {
            Some("total_free_cache") => total.saturating_sub(free).saturating_sub(cache),
            _ => total.saturating_sub(get("MemAvailable")),
        };
        let mem = [total, used, free, get("Shmem"), cache, get("MemAvailable")];
        let swap = [
            get("SwapTotal"),
            get("SwapTotal").saturating_sub(get("SwapFree")),
            get("SwapFree"),
        ];
        let unit: u64 = if p.has('b') {
            0
        } else if p.has('m') {
            1024
        } else if p.has('g') {
            1024 * 1024
        } else {
            1
        };
        let nearest = self.opt_str(name, "round").as_deref() == Some("nearest");
        let show = |v: u64| -> String {
            if human {
                if self.busybox_style(name) {
                    human_busybox(v)
                } else {
                    human_free(v)
                }
            } else if unit == 0 {
                v.saturating_mul(1024).to_string()
            } else if nearest {
                (v.saturating_add(unit / 2) / unit).to_string()
            } else {
                (v / unit).to_string()
            }
        };
        let label = self
            .d
            .option(name, "label_width")
            .and_then(Json::as_u64)
            .unwrap_or(8)
            .min(32) as usize;
        let mut out = " ".repeat(label);
        for h in ["total", "used", "free", "shared", "buff/cache", "available"] {
            out.push_str(&right(h, 12));
        }
        out.push('\n');
        for (tag, row) in [("Mem:", &mem[..]), ("Swap:", &swap[..])] {
            out.push_str(&left(tag, label));
            for v in row {
                out.push_str(&right(&show(*v), 12));
            }
            out.push('\n');
        }
        Outcome::ok(out.into_bytes())
    }

    /// Seconds since boot: from the `boot_time` fact, else the virtual `/proc/uptime`.
    fn uptime_secs(&self) -> u64 {
        if let Some(boot) = self.facts.get("boot_time").and_then(Json::as_i64) {
            return u64::try_from(self.ctx.now_secs().saturating_sub(boot)).unwrap_or(0);
        }
        self.report_file("/proc/uptime")
            .and_then(|t| t.split_whitespace().next().map(str::to_owned))
            .and_then(|s| s.parse::<f64>().ok())
            .map_or(0, |s| s.max(0.0) as u64)
    }

    fn loads(&self) -> [String; 3] {
        let text = self.report_file("/proc/loadavg").unwrap_or_default();
        let mut it = text.split_whitespace();
        std::array::from_fn(|_| it.next().unwrap_or("0.00").to_owned())
    }

    fn clock(&self, fmt: &str, at: i64) -> String {
        let tz = self
            .facts
            .get("tz_offset")
            .and_then(Json::as_i64)
            .unwrap_or(0);
        let zone = self.fact("tz_name").unwrap_or_else(|| "UTC".into());
        timefmt::strftime(at, fmt, tz, &zone, &self.d.dialect.locale)
    }

    /// The first line `uptime`, `w` and `top` print.
    fn uptime_line(&self) -> String {
        let users = self.fact_rows("sessions").len();
        let [a, b, c] = self.loads();
        format!(
            " {} up {},  {users} user{},  load average: {a}, {b}, {c}",
            self.clock("%H:%M:%S", self.ctx.now_secs()),
            up_text(self.uptime_secs()),
            if users == 1 { "" } else { "s" },
        )
    }

    pub(super) fn b_uptime(&self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        if let Some(o) = self.refused_flag(name, &p, "ps") {
            return o;
        }
        let out = if p.has('p') || p.longs.iter().any(|l| l == "pretty") {
            format!("{}\n", pretty_uptime(self.uptime_secs()))
        } else if p.has('s') {
            let boot = self
                .ctx
                .now_secs()
                .saturating_sub(i64::try_from(self.uptime_secs()).unwrap_or(0));
            format!("{}\n", self.clock("%Y-%m-%d %H:%M:%S", boot))
        } else {
            format!("{}\n", self.uptime_line())
        };
        Outcome::ok(out.into_bytes())
    }

    /// Lines the dialect renders for the persona's logins.
    fn session_lines(&self, name: &str, o: &mut Outcome) {
        for row in self.fact_rows("sessions") {
            let extra = x1("s", to_value(&row));
            self.say(o, name, "line", extra, 0, true, false);
        }
    }

    pub(super) fn b_w(&self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "");
        if let Some(o) = self.refused_flag(name, &p, "hsfiou") {
            return o;
        }
        let mut o = Outcome::default();
        if !p.has('h') {
            let line = if self.busybox_style(name) {
                String::new()
            } else {
                format!("{}\n", self.uptime_line())
            };
            o.stdout = line.into_bytes();
            self.say(&mut o, name, "header", BTreeMap::new(), 0, true, false);
        }
        self.session_lines(name, &mut o);
        o
    }

    pub(super) fn b_who(&self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "");
        if let Some(o) = self.refused_flag(name, &p, "abHqu") {
            return o;
        }
        let mut o = Outcome::default();
        let strict = self.d.option(name, "no_operands").and_then(Json::as_bool) == Some(true);
        if strict && !p.operands.is_empty() {
            self.say(&mut o, name, "usage", BTreeMap::new(), 1, true, true);
            return o;
        }
        // `who am i` names the session's own terminal; a session without one has none.
        if p.operands.len() == 2 && !self.tty {
            return o;
        }
        self.session_lines(name, &mut o);
        o
    }

    pub(super) fn b_users(&self, name: &str) -> Outcome {
        let names: Vec<String> = self
            .fact_rows("sessions")
            .iter()
            .map(|s| str_of(s, "user").to_owned())
            .collect();
        let empty_line = self.d.option(name, "empty_line").and_then(Json::as_bool) == Some(true);
        if names.is_empty() && !empty_line {
            return Outcome::default();
        }
        Outcome::ok(format!("{}\n", names.join(" ")).into_bytes())
    }

    // ---------------------------------------------------------------------------------------
    // Processes
    // ---------------------------------------------------------------------------------------

    /// The persona's processes, the ones the session ended with a signal taken out, then the
    /// session's shell and (when `own` is set) the command reporting.
    pub(super) fn processes(&self, own: Option<&str>) -> Vec<Process> {
        let mut list: Vec<Process> = self
            .fact_rows("processes")
            .iter()
            .map(|r| Process {
                pid: num_of(r, "pid"),
                ppid: num_of(r, "ppid"),
                user: str_of(r, "user").to_owned(),
                tty: str_of(r, "tty").to_owned(),
                stat: str_of(r, "stat").to_owned(),
                start: str_of(r, "start").to_owned(),
                time: num_of(r, "time"),
                vsz: num_of(r, "vsz"),
                rss: num_of(r, "rss"),
                cpu: match r.get("cpu") {
                    Some(Json::String(s)) => s.clone(),
                    _ => "0.0".into(),
                },
                mem: match r.get("mem") {
                    Some(Json::String(s)) => s.clone(),
                    _ => "0.0".into(),
                },
                comm: str_of(r, "comm").to_owned(),
                args: str_of(r, "args").to_owned(),
            })
            .filter(|p| !self.ended.contains(&p.pid))
            .collect();
        let shell = self.d.dialect.shell_name.clone();
        let started = self.clock("%H:%M", self.ctx.now_secs());
        let tty = if self.tty { "pts/0" } else { "?" };
        let me = u64::from(self.pid);
        list.push(Process {
            pid: me,
            ppid: 1,
            user: self.user.name.clone(),
            tty: tty.into(),
            stat: "Ss".into(),
            start: started.clone(),
            vsz: 7000,
            rss: 3500,
            cpu: "0.0".into(),
            mem: "0.0".into(),
            comm: shell.clone(),
            args: if self.tty {
                format!("-{shell}")
            } else {
                shell.clone()
            },
            ..Default::default()
        });
        if let Some(command) = own {
            let pid = u64::from(self.last_pid).max(me).saturating_add(1);
            list.push(Process {
                pid,
                ppid: me,
                user: self.user.name.clone(),
                tty: tty.into(),
                stat: "R+".into(),
                start: started,
                vsz: 8000,
                rss: 3600,
                cpu: "0.0".into(),
                mem: "0.0".into(),
                comm: command.split_whitespace().next().unwrap_or("ps").to_owned(),
                args: command.to_owned(),
                ..Default::default()
            });
        }
        list
    }

    pub(super) fn b_ps(&mut self, name: &str, args: &[String]) -> Outcome {
        let busybox = self.busybox_style(name);
        // Options in the three styles procps takes: `aux`, `-ef`, `-o fmt`, `--sort=`.
        let mut flags = String::new();
        let mut bsd = String::new();
        let mut format: Option<Vec<(String, Option<String>)>> = None;
        let mut pids: Vec<u64> = Vec::new();
        let mut sort: Option<String> = None;
        let mut it = args.iter().take(64);
        while let Some(a) = it.next() {
            if let Some(long) = a.strip_prefix("--") {
                match long.split_once('=') {
                    Some(("sort", k)) if !busybox => sort = Some(k.to_owned()),
                    Some(("format", f)) if !busybox => format = Some(columns(f)),
                    _ => return self.bad_option(name, a),
                }
                continue;
            }
            let (dashed, letters) = match a.strip_prefix('-') {
                Some(l) => (true, l),
                None => (false, a.as_str()),
            };
            if !dashed && letters.bytes().all(|b| b.is_ascii_digit()) && !letters.is_empty() {
                pids.push(letters.parse().unwrap_or(0));
                continue;
            }
            for (i, c) in letters.char_indices() {
                match c {
                    'o' | 'O' | 'p' | 'C' | 'u' | 'U' if dashed || c == 'o' => {
                        let attached = letters.get(i + 1..).unwrap_or_default();
                        let value = if attached.is_empty() {
                            it.next().cloned().unwrap_or_default()
                        } else {
                            attached.to_owned()
                        };
                        match c {
                            'o' | 'O' => {
                                format.get_or_insert_with(Vec::new).extend(columns(&value))
                            }
                            'p' => pids.extend(
                                value
                                    .split([',', ' '])
                                    .filter_map(|v| v.parse::<u64>().ok()),
                            ),
                            _ => flags.push(c),
                        }
                        break;
                    }
                    c if dashed => flags.push(c),
                    c => bsd.push(c),
                }
            }
        }
        if busybox {
            // `ps aux` is taken as written; `-u` with a dash is no option of BusyBox.
            if flags.contains('u') {
                return self.bad_option(name, "-u");
            }
            let accepted = "oTweflaxAdu";
            if let Some(c) = flags
                .chars()
                .chain(bsd.chars())
                .find(|c| !accepted.contains(*c))
            {
                return self.bad_option(name, &format!("-{c}"));
            }
            if flags.contains('p') || !pids.is_empty() {
                return self.bad_option(name, "-p");
            }
        }
        let command = if args.is_empty() {
            name.to_owned()
        } else {
            format!("{name} {}", args.join(" "))
        };
        let mut list = self.processes(Some(&command));
        let me = self.user.name.clone();
        let everything =
            busybox || flags.contains(['e', 'A']) || (bsd.contains('a') && bsd.contains('x'));
        if !pids.is_empty() {
            list.retain(|p| pids.contains(&p.pid));
        } else if !everything {
            let tty = if self.tty { "pts/0" } else { "?" };
            if bsd.contains('a') {
                list.retain(|p| p.tty != "?");
            } else if bsd.contains('x') {
                list.retain(|p| p.user == me);
            } else {
                list.retain(|p| p.user == me && p.tty == tty);
            }
        }
        if let Some(key) = &sort {
            let (desc, key) = match key.strip_prefix('-') {
                Some(k) => (true, k),
                None => (false, key.trim_start_matches('+')),
            };
            let weight = |p: &Process| -> u64 {
                match key {
                    "%cpu" | "pcpu" => (p.cpu.parse::<f64>().unwrap_or(0.0) * 10.0) as u64,
                    "%mem" | "pmem" => (p.mem.parse::<f64>().unwrap_or(0.0) * 10.0) as u64,
                    "rss" => p.rss,
                    "vsz" => p.vsz,
                    "time" => p.time,
                    _ => p.pid,
                }
            };
            list.sort_by_key(|p| weight(p));
            if desc {
                list.reverse();
            }
        }
        if !self.pay_entries(list.len()) {
            return Outcome::status(1);
        }
        let table = if let Some(f) = format {
            custom_table(&f, &list, busybox)
        } else if busybox {
            let mut s = String::from("PID   USER     TIME  COMMAND\n");
            for p in &list {
                s.push_str(&format!(
                    "{:>5} {:<8} {:>5} {}\n",
                    p.pid,
                    p.user.chars().take(8).collect::<String>(),
                    format!("{}:{:02}", p.time / 60, p.time % 60),
                    p.args
                ));
            }
            s
        } else if bsd.contains('u') || flags.contains('u') {
            bsd_user_table(&list)
        } else if flags.contains('f') || flags.contains('F') {
            full_table(&list)
        } else if !bsd.is_empty() {
            bsd_table(&list)
        } else {
            short_table(&list)
        };
        // The header alone when nothing matched, with status 1.
        let status = i32::from(list.is_empty());
        let mut o = Outcome::ok(super::octets::encode(&table).into_owned());
        o.status = status;
        o
    }

    pub(super) fn b_top(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "ndpuw");
        let joined = args.join("");
        if !(joined.contains('b') || self.tty) {
            // Without a terminal the interactive screen cannot be drawn.
            let mut o = Outcome::default();
            self.say(&mut o, name, "no_tty", BTreeMap::new(), 1, true, true);
            return o;
        }
        if !joined.contains('b') || p.has('h') {
            // The full-screen program is not emulated.
            return Outcome {
                missing: Some(MissReason::UnsupportedArguments),
                ..Outcome::default()
            };
        }
        let list = self.processes(Some("top"));
        let m = self.meminfo();
        let mib = |k: &str| m.get(k).copied().unwrap_or(0) as f64 / 1024.0;
        let cache = mib("Buffers") + mib("Cached") + mib("SReclaimable");
        let total = mib("MemTotal");
        let swap = mib("SwapTotal");
        let mut s = format!(
            "top - {}\nTasks: {:>3} total,   1 running, {:>3} sleeping,   0 stopped,   0 zombie\n\
             %Cpu(s):  0.0 us,  0.0 sy,  0.0 ni,100.0 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st \n\
             MiB Mem : {total:8.1} total, {:8.1} free, {:8.1} used, {cache:8.1} buff/cache     \n\
             MiB Swap: {swap:8.1} total, {:8.1} free, {:8.1} used. {:8.1} avail Mem \n\n",
            self.uptime_line().trim_start(),
            list.len(),
            list.len().saturating_sub(1),
            mib("MemFree"),
            total - mib("MemAvailable"),
            mib("SwapFree"),
            swap - mib("SwapFree"),
            mib("MemAvailable"),
        );
        s.push_str(
            "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n",
        );
        for p in &list {
            s.push_str(&format!(
                "{:>7} {:<8} {:>3} {:>3} {:>7} {:>6} {:>6} {} {:>5} {:>5} {:>9} {}\n",
                p.pid,
                p.user.chars().take(8).collect::<String>(),
                20,
                0,
                p.vsz,
                p.rss,
                p.rss / 2,
                p.stat.chars().next().unwrap_or('S'),
                p.cpu,
                p.mem,
                format!("{}:{:02}.00", p.time / 60, p.time % 60),
                p.comm
            ));
        }
        Outcome::ok(super::octets::encode(&s).into_owned())
    }

    /// Processes whose name (or command line, with `full`) matches `pattern`.
    fn matching(&self, pattern: &str, full: bool, exact: bool, user: Option<&str>) -> Vec<Process> {
        let anchored = if exact {
            format!("^(?:{pattern})$")
        } else {
            pattern.to_owned()
        };
        let Ok(re) = regex::RegexBuilder::new(&anchored)
            .size_limit(1 << 18)
            .build()
        else {
            return Vec::new();
        };
        self.processes(None)
            .into_iter()
            .filter(|p| user.is_none_or(|u| p.user == u))
            .filter(|p| re.is_match(if full { &p.args } else { &p.comm }))
            .collect()
    }

    pub(super) fn b_pgrep(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "udgPtsF");
        if let Some(o) = self.refused_flag(name, &p, "flaxcnoudvP") {
            return o;
        }
        let Some(pattern) = p.operands.first().cloned() else {
            let mut o = Outcome::default();
            self.say(&mut o, name, "no_pattern", BTreeMap::new(), 2, true, true);
            return o;
        };
        let found = self.matching(
            &pattern,
            p.has('f'),
            p.has('x'),
            p.values.get(&'u').map(String::as_str),
        );
        let me = u64::from(self.pid);
        let found: Vec<Process> = found.into_iter().filter(|x| x.pid != me).collect();
        let mut o = Outcome::status(i32::from(found.is_empty()));
        if p.has('c') {
            o.stdout = format!("{}\n", found.len()).into_bytes();
            return o;
        }
        for q in &found {
            let line = if p.has('a') {
                format!("{} {}\n", q.pid, q.args)
            } else if p.has('l') {
                format!("{} {}\n", q.pid, q.comm)
            } else {
                format!("{}\n", q.pid)
            };
            o.stdout.extend_from_slice(&super::octets::encode(&line));
        }
        o
    }

    pub(super) fn b_pidof(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "o");
        if let Some(o) = self.refused_flag(name, &p, "sxoqwz") {
            return o;
        }
        let mut pids = Vec::new();
        for want in &p.operands {
            let base = want.rsplit('/').next().unwrap_or(want);
            pids.extend(
                self.processes(None)
                    .iter()
                    .filter(|q| q.comm == base)
                    .map(|q| q.pid),
            );
        }
        if p.has('s') {
            pids.truncate(1);
        }
        let mut o = Outcome::status(i32::from(pids.is_empty()));
        if !pids.is_empty() {
            let line: Vec<String> = pids.iter().map(u64::to_string).collect();
            o.stdout = format!("{}\n", line.join(" ")).into_bytes();
        }
        o
    }

    /// `pkill` and `killall`: the matching processes leave the table.
    pub(super) fn b_pkill(&mut self, imp: &str, name: &str, args: &[String]) -> Outcome {
        let mut signal = 15u32;
        let mut rest = Vec::new();
        for a in args.iter().take(64) {
            match a.strip_prefix('-') {
                Some(s) if signal_number(s).is_some() => {
                    signal = signal_number(s).unwrap_or(15);
                }
                _ => rest.push(a.clone()),
            }
        }
        let p = parse(&rest, "us");
        if let Some(o) = self.refused_flag(name, &p, "fxueIqvswr9") {
            return o;
        }
        let mut o = Outcome::default();
        if p.operands.is_empty() {
            self.say(&mut o, name, "no_pattern", BTreeMap::new(), 1, true, true);
            return o;
        }
        let user = p.values.get(&'u').cloned();
        let by_name = imp == "killall";
        let mut any = false;
        for pattern in p.operands.iter().take(32) {
            let found: Vec<Process> = if by_name {
                self.processes(None)
                    .into_iter()
                    .filter(|q| q.comm == *pattern)
                    .collect()
            } else {
                self.matching(pattern, p.has('f'), p.has('x'), user.as_deref())
            };
            let me = u64::from(self.pid);
            let mut hit = false;
            for q in found.iter().filter(|q| q.pid != me && q.pid != 1) {
                if self.ended.len() < MAX_ROWS {
                    self.ended.insert(q.pid);
                }
                self.ctx.emit(ShellEvent::ConfigChanged {
                    path: vec!["processes".to_owned(), q.comm.clone()],
                    op: "kill".to_owned(),
                    old: None,
                    new: Some(serde_json::json!({ "pid": q.pid, "signal": signal })),
                });
                hit = true;
            }
            any |= hit;
            if by_name && !hit {
                self.say(
                    &mut o,
                    name,
                    "no_process",
                    x1("arg", pattern.clone()),
                    1,
                    true,
                    true,
                );
            }
        }
        o.status = i32::from(!any);
        o
    }

    // ---------------------------------------------------------------------------------------
    // Filesystems
    // ---------------------------------------------------------------------------------------

    pub(super) fn b_mount(&self, name: &str, args: &[String]) -> Outcome {
        if !args.is_empty() {
            let p = parse(args, "tol");
            if !(p.operands.is_empty() && p.flags.iter().all(|c| matches!(c, 't' | 'l'))) {
                // Mounting something is not emulated.
                let mut o = Outcome::default();
                self.say(
                    &mut o,
                    name,
                    "not_permitted",
                    BTreeMap::new(),
                    1,
                    true,
                    true,
                );
                return o;
            }
        }
        let wanted = parse(args, "t").values.get(&'t').cloned();
        let text = self.report_file("/proc/mounts").unwrap_or_default();
        let mut out = String::new();
        for line in text.lines().take(MAX_ROWS) {
            let f: Vec<&str> = line.split(' ').collect();
            let (Some(src), Some(dst), Some(kind), Some(opts)) =
                (f.first(), f.get(1), f.get(2), f.get(3))
            else {
                continue;
            };
            if wanted.as_deref().is_some_and(|w| w != *kind) {
                continue;
            }
            out.push_str(&format!("{src} on {dst} type {kind} ({opts})\n"));
        }
        Outcome::ok(super::octets::encode(&out).into_owned())
    }

    pub(super) fn b_df(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "tBx");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        let busybox = self.busybox_style(name);
        let accepted = if busybox { "hmkPTai" } else { "hHmkPTailtBx" };
        if let Some(c) = p.flags.iter().find(|c| !accepted.contains(**c)) {
            return self.bad_option(name, &format!("-{c}"));
        }
        if p.has('i') {
            // No inode counts are kept in the persona's filesystem table.
            return Outcome {
                missing: Some(MissReason::UnsupportedArguments),
                ..Outcome::default()
            };
        }
        let mut rows = self.fact_rows("filesystems");
        let mut o = Outcome::default();
        if !p.operands.is_empty() {
            let mut chosen = Vec::new();
            for want in p.operands.iter().take(32) {
                let Ok(path) = self.path(want) else { continue };
                if self.fs.stat(&path).is_err() {
                    self.fail_path(&mut o, name, "no_such_file", want, 1);
                    continue;
                }
                let at = path.to_string();
                let under = |m: &str| {
                    m == "/" || at == m || at.starts_with(&format!("{}/", m.trim_end_matches('/')))
                };
                if let Some(r) = rows
                    .iter()
                    .filter(|r| under(str_of(r, "mount")))
                    .max_by_key(|r| str_of(r, "mount").len())
                {
                    chosen.push(r.clone());
                }
            }
            rows = chosen;
        }
        if p.values.contains_key(&'t') {
            let t = p.values.get(&'t').cloned().unwrap_or_default();
            rows.retain(|r| str_of(r, "type") == t);
        }
        let human = p.has('h') || p.has('H');
        let posix = p.has('P');
        let with_type = p.has('T');
        let unit: u64 = if p.has('m') { 1024 } else { 1 };
        let size = |kib: u64| -> String {
            if human {
                if busybox {
                    human_busybox(kib)
                } else {
                    human_up(kib.saturating_mul(1024))
                }
            } else {
                kib.div_ceil(unit).to_string()
            }
        };
        let percent = |used: u64, avail: u64| -> String {
            let all = used.saturating_add(avail);
            if all == 0 {
                return "-".into();
            }
            let scaled = u128::from(used).saturating_mul(100);
            let all = u128::from(all);
            let n = if self.opt_str(name, "round").as_deref() == Some("nearest") {
                (scaled + all / 2) / all
            } else {
                scaled.div_ceil(all)
            };
            format!("{n}%")
        };
        let cells: Vec<[String; 7]> = rows
            .iter()
            .map(|r| {
                let used = num_of(r, "used_kib");
                let avail = num_of(r, "available_kib");
                [
                    str_of(r, "source").to_owned(),
                    str_of(r, "type").to_owned(),
                    size(num_of(r, "total_kib")),
                    size(used),
                    size(avail),
                    percent(used, avail),
                    str_of(r, "mount").to_owned(),
                ]
            })
            .collect();
        let total_head = if human {
            "Size"
        } else if unit == 1024 {
            "1M-blocks"
        } else if posix {
            "1024-blocks"
        } else {
            "1K-blocks"
        };
        let avail_head = if human && !busybox {
            "Avail"
        } else {
            "Available"
        };
        let pct_head = if posix && !human { "Capacity" } else { "Use%" };
        let table = if busybox {
            let mut s = String::new();
            let number = 9;
            s.push_str(&left("Filesystem", 20));
            s.push(' ');
            if with_type {
                s.push_str(&left("Type", 10));
                s.push(' ');
            }
            let heads = [total_head, "Used", "Available"];
            for h in heads {
                s.push_str(&right(h, number));
                s.push(' ');
            }
            s.push_str("Use% Mounted on\n");
            for c in &cells {
                s.push_str(&left(&c[0], 20));
                s.push(' ');
                if with_type {
                    s.push_str(&left(&c[1], 10));
                    s.push(' ');
                }
                for v in [&c[2], &c[3], &c[4]] {
                    s.push_str(&right(v, number));
                    s.push(' ');
                }
                s.push_str(&format!("{:>4} {}\n", c[5], c[6]));
            }
            s
        } else {
            let heads = [
                "Filesystem",
                "Type",
                total_head,
                "Used",
                avail_head,
                pct_head,
                "Mounted on",
            ];
            let mins = [14usize, 4, 5, 5, 5, 4, 0];
            let width: Vec<usize> = (0..7)
                .map(|k| {
                    cells
                        .iter()
                        .map(|c| c.get(k).map_or(0, String::len))
                        .chain([
                            heads.get(k).map_or(0, |h| h.len()),
                            mins.get(k).copied().unwrap_or(0),
                        ])
                        .max()
                        .unwrap_or(0)
                })
                .collect();
            let mut s = String::new();
            let mut emit = |row: &[String]| {
                for (k, v) in row.iter().enumerate() {
                    if k == 1 && !with_type {
                        continue;
                    }
                    if k > 0 {
                        s.push(' ');
                    }
                    let w = width.get(k).copied().unwrap_or(0);
                    match k {
                        0 | 1 => s.push_str(&left(v, w)),
                        6 => s.push_str(v),
                        _ => s.push_str(&right(v, w)),
                    }
                }
                s.push('\n');
            };
            emit(&heads.map(str::to_owned));
            for c in &cells {
                emit(c);
            }
            s
        };
        o.stdout = super::octets::encode(&table).into_owned();
        o
    }

    /// `du`: the blocks of the files below each operand.
    pub(super) fn b_du(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "d");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        if let Some(o) = self.refused_flag(name, &p, "shkmcadbx") {
            return o;
        }
        let human = p.has('h');
        let summary = p.has('s');
        let all = p.has('a');
        let depth_limit = p
            .values
            .get(&'d')
            .and_then(|d| d.parse::<usize>().ok())
            .unwrap_or(usize::MAX);
        let unit: u64 = if p.has('m') { 1024 } else { 1 };
        let mut o = Outcome::default();
        let operands = if p.operands.is_empty() {
            vec![".".to_owned()]
        } else {
            p.operands.clone()
        };
        let mut grand = 0u64;
        let mut budget = self.ctx.limits.max_tree_entries;
        for op in operands.iter().take(64) {
            let Ok(root) = self.path(op) else { continue };
            let Ok(meta) = self.fs.lstat(&root) else {
                self.fail_path(&mut o, name, "no_such_file", op, 1);
                continue;
            };
            let mut lines = Vec::new();
            let total = self.disk_use(
                &root,
                op,
                meta.blocks,
                0,
                (summary, all, depth_limit),
                &mut budget,
                &mut lines,
            );
            if lines.is_empty() || lines.last().is_none_or(|(_, shown)| shown != op) {
                lines.push((total, op.clone()));
            }
            grand = grand.saturating_add(total);
            for (blocks, shown) in lines {
                let v = if human {
                    human_up(blocks.saturating_mul(1024))
                } else {
                    blocks.div_ceil(unit).to_string()
                };
                o.stdout
                    .extend_from_slice(&super::octets::encode(&format!("{v}\t{shown}\n")));
                if o.stdout.len() > self.output_bound() {
                    break;
                }
            }
        }
        if p.has('c') {
            let v = if human {
                human_up(grand.saturating_mul(1024))
            } else {
                grand.div_ceil(unit).to_string()
            };
            o.stdout
                .extend_from_slice(format!("{v}\ttotal\n").as_bytes());
        }
        o
    }

    /// Blocks under `dir` (its own included), listing the directories passed on the way.
    #[allow(clippy::too_many_arguments)]
    fn disk_use(
        &self,
        dir: &VPath,
        shown: &str,
        own: u64,
        depth: usize,
        options: (bool, bool, usize),
        budget: &mut usize,
        lines: &mut Vec<(u64, String)>,
    ) -> u64 {
        let (summary, all, depth_limit) = options;
        let mut total = own;
        if depth >= self.ctx.limits.max_path_depth {
            return total;
        }
        let Ok(entries) = self.fs.read_dir(dir) else {
            return total;
        };
        if !self.pay_entries(entries.len()) {
            return total;
        }
        for e in entries {
            if *budget == 0 {
                break;
            }
            *budget -= 1;
            let path = dir.join(&e.name);
            let label = format!("{}/{}", shown.trim_end_matches('/'), e.name);
            if e.meta.kind == FileKind::Dir {
                let inner = self.disk_use(
                    &path,
                    &label,
                    e.meta.blocks,
                    depth + 1,
                    options,
                    budget,
                    lines,
                );
                total = total.saturating_add(inner);
                if !summary && depth < depth_limit {
                    lines.push((inner, label));
                }
            } else {
                total = total.saturating_add(e.meta.blocks);
                if all && !summary && depth < depth_limit {
                    lines.push((e.meta.blocks, label));
                }
            }
        }
        total
    }
}

/// `-o` and `--format` columns: `name` or `name=HEADER`.
fn columns(spec: &str) -> Vec<(String, Option<String>)> {
    spec.split([',', ' '])
        .filter(|s| !s.is_empty())
        .take(32)
        .map(|c| match c.split_once('=') {
            Some((n, h)) => (n.to_owned(), Some(h.to_owned())),
            None => (c.to_owned(), None),
        })
        .collect()
}

/// Header, width (negative: left-aligned) and value of one `-o` column.
fn column(name: &str, p: &Process) -> (&'static str, isize, String) {
    let clock = |secs: u64| {
        format!(
            "{:02}:{:02}:{:02}",
            secs / 3600,
            (secs / 60) % 60,
            secs % 60
        )
    };
    match name {
        "pid" => ("PID", 7, p.pid.to_string()),
        "ppid" => ("PPID", 7, p.ppid.to_string()),
        "user" | "uname" | "euser" => ("USER", -8, p.user.clone()),
        "uid" | "euid" => (
            "UID",
            5,
            if p.user == "root" {
                "0".into()
            } else {
                "1000".into()
            },
        ),
        "comm" | "ucmd" => ("COMMAND", -15, p.comm.clone()),
        "cmd" => ("CMD", -27, p.args.clone()),
        "args" | "command" => ("COMMAND", -27, p.args.clone()),
        "%cpu" | "pcpu" => ("%CPU", 4, p.cpu.clone()),
        "%mem" | "pmem" => ("%MEM", 4, p.mem.clone()),
        "vsz" | "vsize" => ("VSZ", 6, p.vsz.to_string()),
        "rss" | "rsz" => ("RSS", 5, p.rss.to_string()),
        "tty" | "tt" => ("TT", -8, p.tty.clone()),
        "stat" => ("STAT", -4, p.stat.clone()),
        "start" | "stime" => ("STARTED", 8, p.start.clone()),
        "time" | "cputime" => ("TIME", 8, clock(p.time)),
        "etime" => ("ELAPSED", 11, clock(p.time)),
        _ => ("-", 1, "-".into()),
    }
}

fn custom_table(format: &[(String, Option<String>)], list: &[Process], busybox: bool) -> String {
    let blank = Process::default();
    let heads: Vec<(String, isize)> = format
        .iter()
        .map(|(n, h)| {
            let (head, mut width, _) = column(n, &blank);
            if busybox && n == "pid" {
                width = 5;
            }
            (h.clone().unwrap_or_else(|| head.to_owned()), width)
        })
        .collect();
    let line = |cells: &[String]| {
        let mut s = String::new();
        for (k, v) in cells.iter().enumerate() {
            let w = heads.get(k).map_or(1, |h| h.1);
            if k > 0 {
                s.push(' ');
            }
            let last = k + 1 == cells.len();
            if w < 0 {
                if last {
                    s.push_str(v);
                } else {
                    let w = w.unsigned_abs();
                    let cut: String = v.chars().take(w).collect();
                    s.push_str(&left(&cut, w));
                }
            } else {
                s.push_str(&right(v, w.unsigned_abs()));
            }
        }
        s.push('\n');
        s
    };
    let mut out = String::new();
    // With every header given empty, no header line is printed.
    if heads.iter().any(|(h, _)| !h.is_empty()) {
        out.push_str(&line(
            &heads.iter().map(|h| h.0.clone()).collect::<Vec<_>>(),
        ));
    }
    for p in list {
        let cells: Vec<String> = format.iter().map(|(n, _)| column(n, p).2).collect();
        out.push_str(&line(&cells));
    }
    out
}

fn short_table(list: &[Process]) -> String {
    let mut s = String::from("    PID TTY          TIME CMD\n");
    for p in list {
        s.push_str(&format!(
            "{:>7} {:<8} {:02}:{:02}:{:02} {}\n",
            p.pid,
            p.tty,
            p.time / 3600,
            (p.time / 60) % 60,
            p.time % 60,
            p.comm
        ));
    }
    s
}

fn bsd_table(list: &[Process]) -> String {
    let mut s = String::from("    PID TTY      STAT   TIME COMMAND\n");
    for p in list {
        s.push_str(&format!(
            "{:>7} {:<8} {:<4} {:>6} {}\n",
            p.pid,
            p.tty,
            p.stat,
            format!("{}:{:02}", p.time / 60, p.time % 60),
            p.args
        ));
    }
    s
}

fn bsd_user_table(list: &[Process]) -> String {
    let mut s = String::from(
        "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n",
    );
    for p in list {
        let user = if p.user.chars().count() > 8 {
            format!("{}+", p.user.chars().take(7).collect::<String>())
        } else {
            p.user.clone()
        };
        s.push_str(&format!(
            "{:<8} {:>7} {:>4} {:>4} {:>6} {:>5} {:<8} {:<4} {:>5} {:>6} {}\n",
            user,
            p.pid,
            p.cpu,
            p.mem,
            p.vsz,
            p.rss,
            p.tty,
            p.stat,
            p.start,
            format!("{}:{:02}", p.time / 60, p.time % 60),
            p.args
        ));
    }
    s
}

fn full_table(list: &[Process]) -> String {
    let mut s = String::from("UID          PID    PPID  C STIME TTY          TIME CMD\n");
    for p in list {
        s.push_str(&format!(
            "{:<8} {:>7} {:>7} {:>2} {:>5} {:<8} {:02}:{:02}:{:02} {}\n",
            p.user,
            p.pid,
            p.ppid,
            0,
            p.start,
            p.tty,
            p.time / 3600,
            (p.time / 60) % 60,
            p.time % 60,
            p.args
        ));
    }
    s
}

/// `9`, `KILL`, `SIGTERM`…
fn signal_number(s: &str) -> Option<u32> {
    const NAMES: [(&str, u32); 8] = [
        ("HUP", 1),
        ("INT", 2),
        ("QUIT", 3),
        ("KILL", 9),
        ("USR1", 10),
        ("TERM", 15),
        ("CONT", 18),
        ("STOP", 19),
    ];
    if let Ok(n) = s.parse::<u32>() {
        return (1..=64).contains(&n).then_some(n);
    }
    let name = s.strip_prefix("SIG").unwrap_or(s);
    NAMES.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
}
