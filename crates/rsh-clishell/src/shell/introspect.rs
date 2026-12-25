//! Builtins about the shell itself: the directory stack (`pushd`, `popd`, `dirs`), the table
//! of programs already looked up (`hash`), `disown`, `suspend`, `caller`, `compgen`, and the
//! history expansion of an interactive shell (`!!`, `!42`, `!ls`).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};

use minijinja::Value;

use super::engine::{Outcome, ShellEngine};
use super::fs::ShellFs;
use crate::engine::{InputLine, Interaction, Response, Stream};
use crate::event::{MissReason, ShellEvent};

/// Directories the stack holds; the oldest goes first beyond that.
const MAX_DIR_STACK: usize = 64;

/// Longest line a history expansion may make.
const MAX_EXPANDED_LINE: usize = 64 * 1024;

/// Names one `compgen` lists.
const MAX_COMPLETIONS: usize = 4096;

fn x1(k: &'static str, v: impl Into<Value>) -> BTreeMap<&'static str, Value> {
    let mut m = BTreeMap::new();
    m.insert(k, v.into());
    m
}

/// What a history expansion made of a line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Expanded {
    /// Nothing in the line asks for the history.
    Unchanged,
    /// The line to run, shown to the user first.
    Line(String),
    /// The event asked for is not there: the line is not run.
    NotFound(String),
}

/// The words of a history entry as the expansion counts them: split at unquoted blanks.
fn words(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut start = None;
    for (i, c) in line.char_indices() {
        let blank = (c == ' ' || c == '\t') && !single && !double && !escaped;
        if blank {
            if let Some(s) = start.take() {
                out.extend(line.get(s..i));
            }
        } else if start.is_none() {
            start = Some(i);
        }
        if escaped {
            escaped = false;
        } else {
            match c {
                '\\' if !single => escaped = true,
                '\'' if !double => single = !single,
                '"' if !single => double = !double,
                _ => {}
            }
        }
    }
    if let Some(s) = start {
        out.extend(line.get(s..));
    }
    out
}

/// Expands the `!` designators of `line` against `history` (oldest first).
pub(super) fn expand_history(line: &str, history: &[&str]) -> Expanded {
    if !line.contains('!') {
        return Expanded::Unchanged;
    }
    let previous = history.last().copied();
    let mut out = String::new();
    let mut changed = false;
    let (mut single, mut double) = (false, false);
    let mut before = None;
    let mut rest = line;
    while let Some(c) = rest.chars().next() {
        rest = rest.get(c.len_utf8()..).unwrap_or_default();
        let prior = before.replace(c);
        match c {
            '\\' if !single => {
                out.push(c);
                if let Some(n) = rest.chars().next() {
                    out.push(n);
                    rest = rest.get(n.len_utf8()..).unwrap_or_default();
                    before = None;
                }
                continue;
            }
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            _ => {}
        }
        let next = rest.chars().next();
        let asks = c == '!'
            && !single
            && !matches!(prior, Some('$' | '{' | '['))
            && next.is_some_and(|n| {
                !matches!(n, ' ' | '\t' | '\n' | '\r' | '=' | '(') && !(double && n == '"')
            });
        if !asks {
            out.push(c);
            continue;
        }
        let next = next.unwrap_or_default();
        // How many bytes of `rest` the designator takes, and what stands in its place.
        let (used, event, word) = match next {
            '!' => (1, previous, None),
            '$' | '^' | '*' => (1, previous, Some(next)),
            '-' | '0'..='9' => {
                let digits = rest
                    .char_indices()
                    .skip(1)
                    .find(|(_, d)| !d.is_ascii_digit())
                    .map_or(rest.len(), |(i, _)| i);
                let number: Option<i64> = rest.get(..digits).and_then(|d| d.parse().ok());
                let found = number.and_then(|n| {
                    let index = if n < 0 {
                        history
                            .len()
                            .checked_sub(usize::try_from(n.unsigned_abs()).ok()?)?
                    } else {
                        usize::try_from(n).ok()?.checked_sub(1)?
                    };
                    history.get(index).copied()
                });
                (digits, found, None)
            }
            _ => {
                let contains = next == '?';
                let skip = usize::from(contains);
                let end = rest
                    .char_indices()
                    .skip(skip)
                    .find(|(_, d)| {
                        if contains {
                            *d == '?'
                        } else {
                            matches!(
                                d,
                                ' ' | '\t' | ':' | ';' | '&' | '|' | '<' | '>' | '"' | '\''
                            )
                        }
                    })
                    .map_or(rest.len(), |(i, _)| i);
                let text = rest.get(skip..end).unwrap_or_default();
                let found = history.iter().rev().copied().find(|h| {
                    if contains {
                        h.contains(text)
                    } else {
                        h.starts_with(text)
                    }
                });
                let used = if contains && end < rest.len() {
                    end + 1
                } else {
                    end
                };
                (used, found.filter(|_| !text.is_empty()), None)
            }
        };
        let Some(event) = event else {
            let asked = rest.get(..used).unwrap_or_default();
            return Expanded::NotFound(format!("!{asked}"));
        };
        match word {
            None => out.push_str(event),
            Some(kind) => {
                let w = words(event);
                match kind {
                    '$' => out.push_str(w.last().copied().unwrap_or_default()),
                    '^' => out.push_str(w.get(1).copied().unwrap_or_default()),
                    _ => out.push_str(&w.get(1..).unwrap_or_default().join(" ")),
                }
            }
        }
        changed = true;
        rest = rest.get(used..).unwrap_or_default();
        before = None;
        if out.len() > MAX_EXPANDED_LINE {
            return Expanded::NotFound("!".to_owned());
        }
    }
    if changed {
        Expanded::Line(out)
    } else {
        Expanded::Unchanged
    }
}

/// The lines `tail -f` reads and discards before giving up.
const FOLLOW_LINES: usize = 10_000;

impl ShellEngine {
    /// What `tail -f` does after printing: it waits. A background job stays running, and
    /// at a terminal only Ctrl-C ends it; without one the line waits its longest.
    pub(super) async fn follow(
        &mut self,
        mut o: Outcome,
        tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        if o.missing.is_some() {
            return o;
        }
        if self.bg_depth > 0 {
            // Nothing after it in the job runs.
            self.budget = 0;
        } else if self.capture == 0 && self.reads_terminal() {
            if tty {
                let max = self.ctx.limits.max_output_bytes;
                out.push(Stream::Stdout, &std::mem::take(&mut o.stdout), 0, max);
            }
            if self.flush_out(out, io).await {
                o.status = self.status;
                return o;
            }
            // What is typed meanwhile is discarded; each wait is the client's to end.
            for _ in 0..FOLLOW_LINES {
                match io.read_input(Vec::new(), true).await {
                    InputLine::Line(_) => {}
                    InputLine::Eof => break,
                    InputLine::Interrupt => {
                        self.interrupt();
                        o.status = self.status;
                        break;
                    }
                }
            }
        } else {
            o.delay_ms = self.ctx.limits.max_delay_ms;
        }
        o
    }

    /// The captured answer of a tool to `--help` or `--version` (texts
    /// `<command>.help_output` and `<command>.version_output`; option
    /// `<command>.version_short` names a short form).
    pub(super) fn documentation(&self, name: &str, args: &[String]) -> Option<Outcome> {
        let texts = &self.d.dialect.texts;
        if args.is_empty() {
            return self.bare(name);
        }
        if !(texts.contains_key(&format!("{name}.help_output"))
            || texts.contains_key(&format!("{name}.version_output")))
        {
            return None;
        }
        // These run another command: what follows its name is that command's.
        let runs_another = matches!(
            name,
            "env"
                | "nohup"
                | "nice"
                | "sudo"
                | "xargs"
                | "timeout"
                | "busybox"
                | "su"
                | "setsid"
                | "stdbuf"
                | "ionice"
        );
        let short = self
            .d
            .option(name, "version_short")
            .and_then(serde_json::Value::as_str);
        for a in args {
            let key = match a.as_str() {
                "--" => return None,
                "--help" => "help_output",
                "--version" => "version_output",
                a if short == Some(a) => "version_output",
                a if runs_another && !a.starts_with('-') => return None,
                _ => continue,
            };
            if !texts.contains_key(&format!("{name}.{key}")) {
                return None;
            }
            let mut o = Outcome::default();
            self.say(&mut o, name, key, BTreeMap::new(), 0, true, false);
            return Some(o);
        }
        None
    }

    /// The captured answer of a tool run with no argument at all, where its input has no say
    /// (texts `<command>.bare_output` and `<command>.bare_error`, status `<command>.bare`).
    pub(super) fn bare(&self, name: &str) -> Option<Outcome> {
        let texts = &self.d.dialect.texts;
        let keys = ["bare_output", "bare_error"].map(|k| (k, format!("{name}.{k}")));
        if !keys.iter().any(|(_, k)| texts.contains_key(k)) {
            return None;
        }
        let mut o = Outcome::default();
        for (key, full) in &keys {
            if texts.contains_key(full) {
                let to_err = *key == "bare_error";
                self.say(&mut o, name, key, BTreeMap::new(), 0, true, to_err);
            }
        }
        o.status = self.d.status(name, "bare").unwrap_or(1);
        Some(o)
    }

    /// Whether the real command `cmd` has option `opt` (option `<cmd>.real_options`: its
    /// short letters and long names, read off its `--help`).
    pub(super) fn has_real_option(&self, cmd: &str, opt: &str) -> bool {
        let Some(known) = self.d.option(cmd, "real_options") else {
            return false;
        };
        if let Some(long) = opt.strip_prefix("--") {
            let long = long.split('=').next().unwrap_or_default();
            known
                .get("long")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|l| l.iter().any(|l| l.as_str() == Some(long)))
        } else {
            let letter = opt.strip_prefix('-').and_then(|o| o.chars().next());
            letter.is_some_and(|c| {
                known
                    .get("short")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| s.contains(c))
            })
        }
    }

    /// The line an interactive shell runs for a typed one: its history designators are
    /// replaced, and the result shown first (dialect option `history.expansion`). `None`
    /// when an event it asks for is not there, which is said.
    pub(super) fn expand_typed<'a>(
        &mut self,
        raw: &'a [u8],
        resp: &mut Response,
    ) -> Option<Cow<'a, [u8]>> {
        let expands = self.interactive
            && raw.contains(&b'!')
            && raw.len() <= MAX_EXPANDED_LINE
            && self
                .d
                .option("history", "expansion")
                .and_then(serde_json::Value::as_bool)
                == Some(true);
        let Some(line) = expands.then(|| std::str::from_utf8(raw).ok()).flatten() else {
            return Some(Cow::Borrowed(raw));
        };
        self.ctx.meter.work(raw.len() as u64);
        let history: Vec<&str> = self.history.iter().map(String::as_str).collect();
        match expand_history(line, &history) {
            Expanded::Unchanged => Some(Cow::Borrowed(raw)),
            Expanded::Line(new) => {
                // What was typed is kept: the line run is another one.
                self.ctx.emit(ShellEvent::Anomaly {
                    kind: "history_expansion".into(),
                    detail: line.to_owned(),
                });
                self.emit_err(resp, format!("{new}\n").as_bytes());
                Some(Cow::Owned(new.into_bytes()))
            }
            Expanded::NotFound(event) => {
                let shell = self.d.dialect.shell_name.clone();
                let mut o = Outcome::default();
                self.fail(
                    &mut o,
                    &shell,
                    "history_event_not_found",
                    x1("event", event),
                    1,
                );
                o.missing = None;
                self.emit_err(resp, &o.stderr);
                self.status = o.status;
                resp.exit_status = o.status;
                None
            }
        }
    }

    /// `pushd`, `popd` and `dirs`.
    pub(super) fn b_dirs(&mut self, imp: &str, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let (mut long, mut lines, mut numbered, mut clear) = (false, false, false, false);
        let mut operand = None;
        for a in args {
            match a.as_str() {
                "-l" if imp == "dirs" => long = true,
                "-p" if imp == "dirs" => lines = true,
                "-v" if imp == "dirs" => (lines, numbered) = (true, true),
                "-c" if imp == "dirs" => clear = true,
                "--" => {}
                s if s.len() > 1 && (s.starts_with('-') || s.starts_with('+')) => {
                    return self.bad_option(name, s);
                }
                s if imp == "pushd" => operand = Some(s.to_owned()),
                s => return self.bad_option(name, s),
            }
        }
        match imp {
            "pushd" => {
                let from = self.cwd.clone();
                let (target, swapped) = match operand {
                    Some(t) => (t, None),
                    None => match self.dir_stack.pop() {
                        Some(top) => (top.to_string(), Some(top)),
                        None => {
                            self.fail(&mut o, name, "no_other_directory", BTreeMap::new(), 1);
                            return o;
                        }
                    },
                };
                let changed = self.b_cd(name, &[target]);
                if changed.status != 0 {
                    self.dir_stack.extend(swapped);
                    return changed;
                }
                if self.dir_stack.len() >= MAX_DIR_STACK {
                    self.dir_stack.remove(0);
                }
                self.dir_stack.push(from);
            }
            "popd" => {
                let Some(top) = self.dir_stack.pop() else {
                    self.fail(&mut o, name, "stack_empty", BTreeMap::new(), 1);
                    return o;
                };
                let changed = self.b_cd(name, &[top.to_string()]);
                if changed.status != 0 {
                    return changed;
                }
            }
            _ => {}
        }
        if clear {
            self.dir_stack.clear();
            return o;
        }
        let home = self.user.home.clone();
        let shown = std::iter::once(&self.cwd)
            .chain(self.dir_stack.iter().rev())
            .map(|p| {
                let p = p.to_string();
                match p.strip_prefix(&home) {
                    Some(tail)
                        if !long
                            && home.len() > 1
                            && (tail.is_empty() || tail.starts_with('/')) =>
                    {
                        format!("~{tail}")
                    }
                    _ => p,
                }
            })
            .collect::<Vec<_>>();
        let text = if numbered {
            shown
                .iter()
                .enumerate()
                .map(|(i, p)| format!("{i:>2}  {p}\n"))
                .collect()
        } else if lines {
            shown.iter().map(|p| format!("{p}\n")).collect()
        } else {
            format!("{}\n", shown.join(" "))
        };
        o.stdout = text.into_bytes();
        o
    }

    /// Notes that the shell found program `name` on `PATH` and ran it.
    pub(super) fn note_hashed(&mut self, name: &str) {
        if let Some((_, hits)) = self.hashed.get_mut(name) {
            *hits = hits.saturating_add(1);
        } else if let Some(path) = self.find_in_path(name) {
            self.hashed.insert(name.to_owned(), (path, 1));
        }
    }

    /// `hash [-r] [-t] [name…]`.
    pub(super) fn b_hash(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let accepted = self
            .opt_str(name, "flags")
            .unwrap_or_else(|| "rt".to_owned());
        let (mut forget, mut print) = (false, false);
        let mut names = Vec::new();
        for a in args {
            match a.strip_prefix('-').filter(|f| !f.is_empty()) {
                Some(flags) => {
                    for c in flags.chars() {
                        match c {
                            'r' if accepted.contains(c) => forget = true,
                            't' if accepted.contains(c) => print = true,
                            _ => {
                                let mut bad = self.bad_option(name, &format!("-{c}"));
                                // The refusal is what the real builtin says too.
                                if !accepted.contains(c) {
                                    bad.missing = None;
                                }
                                bad.status = 2;
                                return bad;
                            }
                        }
                    }
                }
                None => names.push(a.clone()),
            }
        }
        if forget {
            self.hashed.clear();
        }
        if names.is_empty() {
            if print {
                self.fail(&mut o, name, "no_name", BTreeMap::new(), 1);
            } else if !forget {
                if self.hashed.is_empty() {
                    if self.d.text(name, "empty").is_some() {
                        self.say(&mut o, name, "empty", BTreeMap::new(), 0, true, false);
                    }
                    return o;
                }
                if self.d.text(name, "header").is_some() {
                    self.say(&mut o, name, "header", BTreeMap::new(), 0, true, false);
                }
                let listed: Vec<(String, u32)> = self.hashed.values().cloned().collect();
                for (path, hits) in listed {
                    let mut x = x1("path", path);
                    x.insert("hits", Value::from(format!("{hits:>4}")));
                    self.say(&mut o, name, "line", x, 0, true, false);
                }
                o.status = 0;
            }
            return o;
        }
        let builtins = self.shell_builtins();
        let several = names.len() > 1;
        let mut status = 0;
        for n in names {
            let found = self
                .hashed
                .get(&n)
                .map(|(p, _)| p.clone())
                .or_else(|| (!print).then(|| self.find_in_path(&n)).flatten());
            match found {
                Some(path) if print => {
                    let line = if several {
                        format!("{n}\t{path}\n")
                    } else {
                        format!("{path}\n")
                    };
                    o.stdout.extend_from_slice(line.as_bytes());
                }
                Some(path) => {
                    if !builtins.contains(&n) {
                        self.hashed.insert(n, (path, 0));
                    }
                }
                None if !print && builtins.contains(&n) => {}
                None => {
                    self.fail(&mut o, name, "not_found", x1("name", n), 1);
                    status = o.status;
                }
            }
        }
        o.status = status;
        o
    }

    /// `disown [-a] [-r] [-h] [job…]`.
    pub(super) fn b_disown(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let (mut all, mut running, mut keep) = (false, false, false);
        let mut jobs = Vec::new();
        for a in args {
            match a.as_str() {
                "-a" => all = true,
                "-r" => running = true,
                "-h" => keep = true,
                s if s.len() > 1 && s.starts_with('-') => return self.bad_option(name, s),
                s => jobs.push(s.to_owned()),
            }
        }
        let now = self.now_ms();
        if jobs.is_empty() {
            if all || running {
                if !keep {
                    self.jobs.retain(|j| running && j.done_at <= now);
                }
                return o;
            }
            // The current job: the latest, whether it has ended or not.
            match self.jobs.len().checked_sub(1) {
                Some(k) if !keep => {
                    self.jobs.remove(k);
                }
                Some(_) => {}
                None => self.fail(&mut o, name, "no_such_job", x1("job", "current"), 1),
            }
            return o;
        }
        for t in jobs {
            let found = match t.strip_prefix('%') {
                Some(n) => self.jobs.iter().position(|j| n.parse() == Ok(j.n)),
                None => self.jobs.iter().position(|j| t.parse() == Ok(j.pid)),
            };
            match found {
                Some(k) if !keep => {
                    self.jobs.remove(k);
                }
                Some(_) => {}
                None => self.fail(&mut o, name, "no_such_job", x1("job", t), 1),
            }
        }
        o
    }

    /// `suspend`: a shell without job control, or a login shell, does not stop.
    pub(super) fn b_suspend(&mut self, name: &str) -> Outcome {
        let mut o = Outcome::default();
        let key = if self.interactive {
            "login"
        } else {
            "no_job_control"
        };
        self.fail(&mut o, name, key, BTreeMap::new(), 1);
        o
    }

    /// `caller [n]`: where the running function was called from, on a command line.
    pub(super) fn b_caller(&mut self, args: &[String]) -> Outcome {
        if self.func_depth == 0 || !args.is_empty() {
            return Outcome::status(1);
        }
        if self.arg0.is_some() {
            // Inside a script the names of the files and functions would be needed.
            return Outcome {
                missing: Some(MissReason::UnsupportedArguments),
                status: 1,
                ..Outcome::default()
            };
        }
        Outcome::ok(format!("{} NULL\n", self.line_number()).into_bytes())
    }

    /// `compgen`: the candidates of a completion.
    pub(super) fn b_compgen(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut kinds = Vec::new();
        let mut list = None;
        let mut prefix = String::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "-a" => kinds.push("alias"),
                "-b" => kinds.push("builtin"),
                "-c" => kinds.push("command"),
                "-e" => kinds.push("export"),
                "-k" => kinds.push("keyword"),
                "-v" => kinds.push("variable"),
                "-A" => match it.next().map(String::as_str) {
                    Some(
                        k @ ("alias" | "builtin" | "command" | "export" | "keyword" | "variable"
                        | "function"),
                    ) => kinds.push(k),
                    _ => return self.bad_option(name, a),
                },
                "-W" => list = it.next().cloned(),
                "--" => {}
                s if s.len() > 1 && s.starts_with('-') => return self.bad_option(name, s),
                s => s.clone_into(&mut prefix),
            }
        }
        // An action named again adds nothing: each is one switch.
        let mut named = Vec::new();
        kinds.retain(|k| {
            let new = !named.contains(k);
            named.push(*k);
            new
        });
        let mut found: Vec<String> = Vec::new();
        for kind in kinds {
            match kind {
                "alias" => found.extend(self.aliases.keys().cloned()),
                "builtin" => found.extend(self.shell_builtins()),
                "keyword" => found.extend(self.shell_keywords()),
                "function" => found.extend(self.funcs.keys().cloned()),
                "variable" => {
                    let mut names: Vec<String> =
                        self.vars.scalars().map(|(k, _)| k.to_owned()).collect();
                    names.sort();
                    found.extend(names);
                }
                "export" => {
                    let mut names: Vec<String> =
                        self.vars.exported().map(|(k, _)| k.to_owned()).collect();
                    names.sort();
                    found.extend(names);
                }
                "command" => {
                    found.extend(self.aliases.keys().cloned());
                    found.extend(self.shell_keywords());
                    found.extend(self.funcs.keys().cloned());
                    found.extend(self.shell_builtins());
                    found.extend(self.path_programs(&prefix));
                }
                _ => {}
            }
        }
        if let Some(words) = list {
            let ifs = self.vars.get("IFS").unwrap_or(" \t\n");
            // Both may be as long as any variable: paid for first, and the separators
            // looked up in a set, not by reading all of them for every character.
            if !self
                .ctx
                .meter
                .work((words.len() as u64).saturating_add(ifs.len() as u64))
            {
                return Outcome::status(1);
            }
            let ifs: HashSet<char> = ifs.chars().collect();
            found.extend(
                words
                    .split(|c| ifs.contains(&c))
                    .filter(|w| !w.is_empty())
                    .take(MAX_COMPLETIONS)
                    .map(str::to_owned),
            );
        }
        found.retain(|w| w.starts_with(&prefix));
        found.truncate(MAX_COMPLETIONS);
        if found.is_empty() {
            return Outcome::status(1);
        }
        let mut text = found.join("\n");
        text.push('\n');
        Outcome::ok(text.into_bytes())
    }

    /// Names in the directories of `PATH` that start with `prefix`, directory by directory.
    fn path_programs(&mut self, prefix: &str) -> Vec<String> {
        let path = self.vars.get("PATH").unwrap_or_default().to_owned();
        let mut out = Vec::new();
        for dir in path.split(':').take(32) {
            let Ok(dir) = self.path(dir) else { continue };
            let Ok(entries) = self.fs.read_dir(&dir) else {
                continue;
            };
            if !self.pay_entries(entries.len()) {
                break;
            }
            let mut names: Vec<String> = entries
                .into_iter()
                .filter(|e| e.name.starts_with(prefix))
                .map(|e| e.name)
                .collect();
            names.sort();
            out.extend(names);
            if out.len() >= MAX_COMPLETIONS {
                break;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn history_designators_are_expanded() {
        let history = ["echo one two", "ls /tmp", "echo 'a b' c"];
        let line = |l: &str| expand_history(l, &history);
        assert_eq!(line("!!"), Expanded::Line("echo 'a b' c".into()));
        assert_eq!(line("sudo !!"), Expanded::Line("sudo echo 'a b' c".into()));
        assert_eq!(line("!1"), Expanded::Line("echo one two".into()));
        assert_eq!(line("!-2"), Expanded::Line("ls /tmp".into()));
        assert_eq!(line("!ls -l"), Expanded::Line("ls /tmp -l".into()));
        assert_eq!(line("echo !$"), Expanded::Line("echo c".into()));
        assert_eq!(line("echo !^"), Expanded::Line("echo 'a b'".into()));
        assert_eq!(line("!?one?"), Expanded::Line("echo one two".into()));
        assert_eq!(line("!nothing"), Expanded::NotFound("!nothing".into()));
        assert_eq!(line("echo \"a!b\""), Expanded::NotFound("!b".into()));
        for plain in [
            "echo '!!'",
            "echo \\!!",
            "echo $!",
            "[ a != b ]",
            "echo hi!",
            "! true",
        ] {
            assert_eq!(line(plain), Expanded::Unchanged, "{plain}");
        }
    }

    proptest! {
        #[test]
        fn any_line_expands_without_panic(
            line in ".{0,80}",
            history in proptest::collection::vec(".{0,40}", 0..6),
        ) {
            let history: Vec<&str> = history.iter().map(String::as_str).collect();
            if let Expanded::Line(out) = expand_history(&line, &history) {
                prop_assert!(out.len() <= MAX_EXPANDED_LINE + 80);
            }
        }
    }
}

/// A command of several lines as bash keeps it in its history (`cmdhist`): one line, with a
/// `;` where the line's end separated two commands. Newlines inside quotes and here-documents
/// stay.
pub(super) fn history_line(src: &str) -> String {
    if !src.contains('\n') {
        return src.to_owned();
    }
    let mut out = String::with_capacity(src.len().saturating_add(16));
    let (mut single, mut double, mut back, mut comment, mut escaped) =
        (false, false, false, false, false);
    // How many `case` are open: their patterns end in `)`.
    let mut cases = 0usize;
    let mut word = String::new();
    let mut chars = src.chars().peekable();
    while let Some(c) = chars.next() {
        if escaped {
            escaped = false;
            if c == '\n' {
                // A line carried on: the backslash and the newline go.
                out.pop();
                continue;
            }
            out.push(c);
            continue;
        }
        if c.is_ascii_alphabetic() && !single && !double && !comment {
            word.push(c);
        } else {
            match word.as_str() {
                "case" => cases += 1,
                "esac" => cases = cases.saturating_sub(1),
                _ => {}
            }
            word.clear();
        }
        match c {
            '\\' if !single && !comment => escaped = true,
            '\'' if !double && !back && !comment => single = !single,
            '"' if !single && !comment => double = !double,
            '`' if !single && !comment => back = !back,
            '#' if !single && !double && !comment => {
                comment = out.chars().next_back().is_none_or(char::is_whitespace);
            }
            // A here-document is kept as it was typed.
            '<' if !single && !double && !comment && chars.peek() == Some(&'<') => {
                chars.next();
                if chars.peek() != Some(&'<') {
                    return src.to_owned();
                }
                out.push('<');
            }
            '\n' if !single && !double => {
                comment = false;
                let before = out.trim_end_matches([' ', '\t']);
                let last = before
                    .rsplit(|c: char| !c.is_ascii_alphabetic())
                    .next()
                    .unwrap_or_default();
                let opens = before.ends_with(['(', '|', '&', ';', '{'])
                    || (cases > 0 && before.ends_with(')'))
                    || matches!(
                        last,
                        "then" | "do" | "else" | "if" | "while" | "until" | "elif" | "in"
                    );
                let empty = before.is_empty();
                out.truncate(before.len());
                if chars.peek().is_some() && !empty {
                    out.push_str(if opens { " " } else { "; " });
                }
                continue;
            }
            _ => {}
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod history_tests {
    use super::history_line;

    /// As `history` of an interactive bash 5.2 showed these after they were typed over
    /// several lines.
    #[test]
    fn lines_are_joined_as_bash_joins_them() {
        for (typed, kept) in [
            (
                "for i in 1 2\ndo echo $i\ndone",
                "for i in 1 2; do echo $i; done",
            ),
            ("if true; then\necho y\nfi", "if true; then echo y; fi"),
            ("echo a \\\nb", "echo a b"),
            ("echo \"x\ny\"", "echo \"x\ny\""),
            ("(\necho p\n)", "( echo p; )"),
            ("echo z |\ncat", "echo z | cat"),
        ] {
            assert_eq!(history_line(typed), kept, "{typed:?}");
        }
    }

    proptest::proptest! {
        #[test]
        fn joining_takes_any_text(src in "[ -~\n]{0,200}") {
            let kept = history_line(&src);
            proptest::prop_assert!(kept.len() <= src.len() * 2);
        }
    }
}
