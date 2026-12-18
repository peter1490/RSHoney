//! Built-in commands over the virtual filesystem.
//!
//! Every message is a dialect text looked up as `<command>.<key>` then `<key>`; a missing
//! text makes the answer a miss. Exit statuses come from the dialect's `statuses` with the
//! same lookup, defaulting to the conventional value given at each call.

use std::collections::BTreeMap;

use base64::Engine as _;
use minijinja::value::Value;
use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};

use super::engine::{Outcome, ShellEngine};
use super::fs::{FileKind, FileMeta, FsError, VPath};
use super::interp::reads_stdin;
use super::{awk, ls, net, printf, text};
use crate::engine::{Interaction, Response};
use crate::event::{MissReason, ShellEvent, WriteCause};
use crate::hooks::{FetchOutcome, FetchRequest};
use crate::template::to_value;
use crate::timefmt;

/// Parsed command-line options.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Opts {
    pub flags: Vec<(char, Option<String>)>,
    pub operands: Vec<String>,
}

impl Opts {
    /// Whether `c` was given.
    pub fn has(&self, c: char) -> bool {
        self.flags.iter().any(|(f, _)| *f == c)
    }

    /// Last value of `c`.
    pub fn value(&self, c: char) -> Option<&str> {
        self.flags
            .iter()
            .rev()
            .find(|(f, _)| *f == c)
            .and_then(|(_, v)| v.as_deref())
    }

    /// All values of `c`.
    pub fn values(&self, c: char) -> Vec<&str> {
        self.flags
            .iter()
            .filter(|(f, _)| *f == c)
            .filter_map(|(_, v)| v.as_deref())
            .collect()
    }
}

/// Parses options anywhere among `args` (GNU style; `--` ends them, `-` is an operand).
/// `allowed` lists flag letters, `with_value` those taking a value, `long` maps long names.
/// An unknown option is returned as `Err` with its text.
pub fn parse_opts(
    args: &[String],
    allowed: &str,
    with_value: &str,
    long: &[(&str, char)],
) -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            o.operands.extend(it.by_ref().cloned());
            break;
        }
        if let Some(name) = a.strip_prefix("--") {
            let (name, inline) = match name.split_once('=') {
                Some((n, v)) => (n, Some(v.to_owned())),
                None => (name, None),
            };
            let Some((_, c)) = long.iter().find(|(l, _)| *l == name) else {
                return Err(a.clone());
            };
            let v = if with_value.contains(*c) {
                match inline {
                    Some(v) => Some(v),
                    None => Some(it.next().cloned().ok_or_else(|| a.clone())?),
                }
            } else {
                None
            };
            o.flags.push((*c, v));
            continue;
        }
        let Some(cluster) = a.strip_prefix('-').filter(|c| !c.is_empty()) else {
            o.operands.push(a.clone());
            continue;
        };
        for (i, c) in cluster.char_indices() {
            if !allowed.contains(c) {
                return Err(format!("-{c}"));
            }
            if with_value.contains(c) {
                let rest = cluster.get(i + c.len_utf8()..).unwrap_or_default();
                let v = if rest.is_empty() {
                    it.next().cloned().ok_or_else(|| format!("-{c}"))?
                } else {
                    rest.to_owned()
                };
                o.flags.push((c, Some(v)));
                break;
            }
            o.flags.push((c, None));
        }
    }
    Ok(o)
}

fn x1(k: &'static str, v: impl Into<Value>) -> BTreeMap<&'static str, Value> {
    let mut m = BTreeMap::new();
    m.insert(k, v.into());
    m
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Applies a `chmod` mode (octal or symbolic) to `cur`.
pub fn apply_mode(spec: &str, cur: u32, umask: u32, is_dir: bool) -> Option<u32> {
    if !spec.is_empty() && spec.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return u32::from_str_radix(spec, 8).ok().filter(|m| *m <= 0o7777);
    }
    let mut mode = cur & 0o7777;
    for clause in spec.split(',') {
        let mut chars = clause.chars().peekable();
        let mut who = 0u32;
        while let Some(&c) = chars.peek() {
            match c {
                'u' => who |= 0o4700,
                'g' => who |= 0o2070,
                'o' => who |= 0o1007,
                'a' => who |= 0o7777,
                _ => break,
            }
            chars.next();
        }
        let explicit = who != 0;
        if !explicit {
            who = 0o7777;
        }
        let mut any = false;
        while let Some(op) = chars.next() {
            if !matches!(op, '+' | '-' | '=') {
                return None;
            }
            let mut bits = 0u32;
            while let Some(&c) = chars.peek() {
                match c {
                    'r' => bits |= 0o444,
                    'w' => bits |= 0o222,
                    'x' => bits |= 0o111,
                    'X' => {
                        if is_dir || mode & 0o111 != 0 {
                            bits |= 0o111;
                        }
                    }
                    's' => bits |= 0o6000,
                    't' => bits |= 0o1000,
                    _ => break,
                }
                chars.next();
            }
            let mut mask = bits & who;
            if !explicit {
                mask &= !umask;
            }
            match op {
                '+' => mode |= mask,
                '-' => mode &= !mask,
                _ => {
                    mode &= !who;
                    mode |= mask;
                }
            }
            any = true;
        }
        if !any {
            return None;
        }
    }
    Some(mode)
}

impl ShellEngine {
    /// Runs built-in `imp` invoked as `name`.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn builtin(
        &mut self,
        imp: &str,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let args: Vec<String> = argv.iter().skip(1).map(|a| lossy(a)).collect();
        let argv_s: Vec<String> = argv.iter().map(|a| lossy(a)).collect();
        // A filter without input of its own reads the enclosing compound's input, or the
        // terminal (`cat` echoes each line as it comes).
        let mut stdin = stdin;
        if stdin.is_none() && imp != "read" && reads_stdin(imp, &args) {
            let stream = imp == "cat" && tty && args.is_empty();
            let from_terminal = self.stdin_stack.is_empty();
            match self.inherited_stdin(stream, out, io).await {
                Ok(Some(d)) if stream && from_terminal => {
                    let _ = d;
                    return Outcome::default();
                }
                Ok(d) => stdin = d,
                Err(()) => return Outcome::status(self.status),
            }
        }
        if super::interp::is_language_builtin(imp)
            && let Some(o) = self
                .language_builtin(imp, name, &args, stdin.take(), out, io)
                .await
        {
            return o;
        }
        match imp {
            "cd" => self.b_cd(name, &args),
            "pwd" => Outcome::ok(format!("{}\n", self.cwd).into_bytes()),
            "echo" => self.b_echo(argv),
            "printf" => self.b_printf(name, argv),
            "export" => self.b_export(name, &args),
            "unset" => {
                for a in &args {
                    self.vars.shift_remove(a);
                }
                Outcome::default()
            }
            "env" => self.b_env(name, argv, stdin, tty, out, io).await,
            "true" => Outcome::default(),
            "false" => Outcome::status(1),
            "exit" => self.b_exit(name, &args),
            "history" => self.b_history(name, &args),
            "which" => self.b_which(name, &args),
            "type" => self.b_type(name, &args),
            "command" => self.b_command(name, argv, stdin, tty, out, io).await,
            "sleep" => self.b_sleep(name, &args),
            "ls" => self.b_ls(name, &args, tty),
            "cat" => self.b_cat(name, &args, stdin),
            "head" | "tail" => self.b_head_tail(imp, name, &args, stdin),
            "wc" => self.b_wc(name, &args, stdin),
            "grep" => self.b_grep(name, &args, stdin),
            "sort" => self.b_sort(name, &args, stdin),
            "uniq" => self.b_uniq(name, &args, stdin),
            "cut" => self.b_cut(name, &args, stdin),
            "tr" => self.b_tr(name, &args, stdin),
            "awk" => self.b_awk(name, &args, stdin),
            "base64" => self.b_base64(name, &args, stdin),
            "touch" => self.b_touch(name, &args),
            "mkdir" => self.b_mkdir(name, &args),
            "rm" => self.b_rm(name, &args),
            "rmdir" => self.b_rmdir(name, &args),
            "cp" => self.b_cp(name, &args),
            "mv" => self.b_mv(name, &args),
            "chmod" => self.b_chmod(name, &args),
            "ln" => self.b_ln(name, &args),
            "stat" => self.b_stat(name, &args),
            "wget" => self.b_wget(name, &argv_s, &stdin).await,
            "curl" => self.b_curl(name, &argv_s, tty, &stdin).await,
            "tftp" => self.b_tftp(name, &argv_s).await,
            "ftpget" => self.b_ftpget(name, &argv_s).await,
            "sh" => self.b_sh(name, argv, stdin, out, io).await,
            "source" => self.b_source(name, &args, out, io).await,
            "busybox" => self.b_busybox(name, argv, stdin, tty, out, io).await,
            "nohup" => self.b_nohup(name, argv, stdin, tty, out, io).await,
            _ => Outcome {
                missing: Some(MissReason::NotCaptured),
                ..Default::default()
            },
        }
    }

    /// An option the emulation does not know: the dialect's text, flagged as a miss because
    /// the real command might accept it.
    fn bad_option(&self, cmd: &str, opt: &str) -> Outcome {
        let mut o = Outcome::default();
        self.fail(
            &mut o,
            cmd,
            "invalid_option",
            x1("option", opt.to_owned()),
            1,
        );
        o.missing = Some(MissReason::UnsupportedArguments);
        o
    }

    /// Reads operands (or standard input when none, or for `-`).
    fn inputs(
        &mut self,
        cmd: &str,
        files: &[String],
        stdin: &Option<Vec<u8>>,
        o: &mut Outcome,
    ) -> Vec<(Option<String>, Vec<u8>)> {
        if files.is_empty() {
            return vec![(None, stdin.clone().unwrap_or_default())];
        }
        let mut v = Vec::new();
        for f in files {
            if f == "-" {
                v.push((None, stdin.clone().unwrap_or_default()));
                continue;
            }
            match self.read_file(f) {
                Ok(d) => v.push((Some(f.clone()), d)),
                Err(e) => self.fail_path(o, cmd, e.key(), f, 1),
            }
        }
        v
    }

    /// Operands of a recursive search with directories replaced by the regular files below
    /// them (no operand: the working directory, shown without a `./` prefix); links inside
    /// a tree are followed only with `follow`. Bounded by `max_tree_entries`.
    fn expand_trees(
        &mut self,
        cmd: &str,
        operands: &[String],
        follow: bool,
    ) -> (Vec<String>, bool) {
        let mut out = Vec::new();
        let mut any_dir = false;
        let mut budget = self.ctx.limits.max_tree_entries;
        let implicit = operands.is_empty();
        let ops: Vec<String> = if implicit {
            vec![".".to_owned()]
        } else {
            operands.to_vec()
        };
        for op in ops {
            let is_dir = self
                .path(&op)
                .and_then(|p| self.fs.stat(&p))
                .is_ok_and(|m| m.kind == FileKind::Dir);
            if !is_dir {
                out.push(op);
                continue;
            }
            any_dir = true;
            let Ok(root) = self.path(&op) else { continue };
            let mut stack: Vec<(VPath, String)> = vec![(root, String::new())];
            while let Some((d, shown)) = stack.pop() {
                let Ok(entries) = self.fs.read_dir(&d) else {
                    continue;
                };
                let mut subdirs = Vec::new();
                for e in entries {
                    if budget == 0 {
                        self.ctx.emit(ShellEvent::Anomaly {
                            kind: "tree_limit".into(),
                            detail: cmd.to_owned(),
                        });
                        return (out, any_dir);
                    }
                    budget -= 1;
                    let rel = if shown.is_empty() {
                        e.name.clone()
                    } else {
                        format!("{shown}/{}", e.name)
                    };
                    let display = if implicit {
                        rel.clone()
                    } else if op.ends_with('/') {
                        format!("{op}{rel}")
                    } else {
                        format!("{op}/{rel}")
                    };
                    let p = d.join(&e.name);
                    let kind = if e.meta.kind == FileKind::Symlink && follow {
                        self.fs
                            .stat(&p)
                            .map(|m| m.kind)
                            .unwrap_or(FileKind::Symlink)
                    } else {
                        e.meta.kind
                    };
                    match kind {
                        FileKind::Dir => subdirs.push((p, rel)),
                        FileKind::File => out.push(display),
                        _ => {}
                    }
                }
                stack.extend(subdirs.into_iter().rev());
            }
        }
        (out, any_dir)
    }

    /// How the dialect names standard input in headers and prefixes.
    fn stdin_name(&self, cmd: &str, o: &mut Outcome) -> String {
        match self.text(cmd, "stdin_name", BTreeMap::new()) {
            Some(t) => t,
            None => {
                if o.missing.is_none() {
                    o.missing = Some(MissReason::MissingText {
                        key: format!("{cmd}.stdin_name"),
                    });
                }
                "-".into()
            }
        }
    }

    fn concat(
        &mut self,
        cmd: &str,
        files: &[String],
        stdin: &Option<Vec<u8>>,
        o: &mut Outcome,
    ) -> Vec<u8> {
        let mut all = Vec::new();
        for (_, d) in self.inputs(cmd, files, stdin, o) {
            all.extend(d);
            if all.len() > self.ctx.limits.max_file_bytes {
                all.truncate(self.ctx.limits.max_file_bytes);
                break;
            }
        }
        all
    }

    // ---------------------------------------------------------------------------------------
    // Shell state
    // ---------------------------------------------------------------------------------------

    fn b_cd(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let mut print = false;
        let target = match args.first().map(String::as_str) {
            None => self
                .vars
                .get("HOME")
                .cloned()
                .unwrap_or_else(|| self.user.home.clone()),
            Some("-") => match self.vars.get("OLDPWD") {
                Some(v) => {
                    print = true;
                    v.clone()
                }
                None => {
                    self.fail(&mut o, name, "oldpwd_not_set", BTreeMap::new(), 1);
                    return o;
                }
            },
            Some(a) => a.to_owned(),
        };
        let p = match self.path(&target) {
            Ok(p) => p,
            Err(e) => {
                self.fail_path(&mut o, name, e.key(), &target, 1);
                return o;
            }
        };
        let key = match self.fs.stat(&p) {
            Ok(m) if m.kind != FileKind::Dir => Some("not_a_directory"),
            Ok(m) if !self.can(&m, 1) => Some("permission_denied"),
            Ok(_) => None,
            Err(e) => Some(e.key()),
        };
        if let Some(k) = key {
            self.fail_path(&mut o, name, k, &target, 1);
            return o;
        }
        let from = self.cwd.to_string();
        self.cwd = p;
        let to = self.cwd.to_string();
        self.set_var("OLDPWD".into(), from.clone());
        self.set_var("PWD".into(), to.clone());
        self.ctx.emit(ShellEvent::DirectoryChanged {
            from,
            to: to.clone(),
        });
        if print {
            o.stdout = format!("{to}\n").into_bytes();
        }
        o
    }

    fn b_echo(&self, argv: &[Vec<u8>]) -> Outcome {
        let spec = &self.d.dialect.echo;
        let mut newline = true;
        let mut esc = spec.escapes_by_default;
        let mut i = 1;
        if spec.options {
            while let Some(a) = argv.get(i) {
                let flags = a
                    .strip_prefix(b"-")
                    .filter(|r| !r.is_empty() && r.iter().all(|c| matches!(c, b'n' | b'e' | b'E')));
                let Some(flags) = flags else { break };
                for c in flags {
                    match c {
                        b'n' => newline = false,
                        b'e' => esc = true,
                        _ => esc = false,
                    }
                }
                i += 1;
            }
        }
        let mut out = Vec::new();
        for (k, a) in argv.iter().skip(i).enumerate() {
            if k > 0 {
                out.push(b' ');
            }
            if esc {
                let (b, stop) = printf::echo_escapes(a, spec.hex_escapes);
                out.extend(b);
                if stop {
                    return Outcome::ok(out);
                }
            } else {
                out.extend_from_slice(a);
            }
        }
        if newline {
            out.push(b'\n');
        }
        Outcome::ok(out)
    }

    fn b_printf(&self, name: &str, argv: &[Vec<u8>]) -> Outcome {
        let Some(fmt) = argv.get(1) else {
            let mut o = Outcome::default();
            self.fail(&mut o, name, "usage", BTreeMap::new(), 2);
            return o;
        };
        let rest = argv.get(2..).unwrap_or_default();
        Outcome::ok(printf::printf(fmt, rest, self.ctx.limits.max_output_bytes))
    }

    fn b_export(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        if args.is_empty() || args.iter().all(|a| a == "-p") {
            match self.text(name, "list", BTreeMap::new()) {
                Some(t) => o.stdout = t.into_bytes(),
                None => {
                    o.missing = Some(MissReason::MissingText {
                        key: format!("{name}.list"),
                    })
                }
            }
            return o;
        }
        for a in args {
            let (k, v) = match a.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (a.as_str(), None),
            };
            let valid = k
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if !valid {
                self.fail(&mut o, name, "invalid_identifier", x1("name", a.clone()), 1);
                continue;
            }
            // `export NAME` without a value only marks it; exports are not tracked.
            if let Some(v) = v {
                self.set_var(k.to_owned(), v.to_owned());
            }
        }
        o
    }

    async fn b_env(
        &mut self,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut i = 1;
        let mut tmp: Vec<(String, String)> = Vec::new();
        while let Some(a) = argv.get(i) {
            let s = lossy(a);
            if s.starts_with('-') {
                return self.bad_option(name, &s);
            }
            match s.split_once('=') {
                Some((k, v)) if !k.is_empty() => tmp.push((k.to_owned(), v.to_owned())),
                _ => break,
            }
            i += 1;
        }
        let saved: Vec<(String, Option<String>)> = tmp
            .iter()
            .map(|(k, _)| (k.clone(), self.vars.get(k).cloned()))
            .collect();
        for (k, v) in tmp {
            self.set_var(k, v);
        }
        let o = if i >= argv.len() {
            let mut s = Vec::new();
            for (k, v) in &self.vars {
                s.extend_from_slice(format!("{k}={v}\n").as_bytes());
            }
            Outcome::ok(s)
        } else {
            let rest = argv.get(i..).unwrap_or_default().to_vec();
            self.dispatch(rest, stdin, tty, out, io).await
        };
        for (k, v) in saved {
            match v {
                Some(v) => {
                    self.set_var(k, v);
                }
                None => {
                    self.vars.shift_remove(&k);
                }
            }
        }
        o
    }

    fn b_exit(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::status(self.status);
        if let Some(a) = args.first() {
            match a.parse::<i64>() {
                Ok(n) => o.status = i32::try_from(n.rem_euclid(256)).unwrap_or(0),
                Err(_) => self.fail(&mut o, name, "numeric_required", x1("arg", a.clone()), 2),
            }
        }
        self.logout = true;
        o
    }

    fn b_history(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        if args.first().map(String::as_str) == Some("-c") {
            self.history.clear();
            return o;
        }
        let base = self.opt_u64(name, "base").unwrap_or(1);
        let lines: Vec<String> = self.history.iter().cloned().collect();
        for (i, l) in lines.into_iter().enumerate() {
            let mut x = x1("line", l);
            x.insert("n", Value::from(base.saturating_add(i as u64)));
            match self.text(name, "line", x) {
                Some(t) => o.stdout.extend_from_slice(t.as_bytes()),
                None => {
                    o.missing = Some(MissReason::MissingText {
                        key: format!("{name}.line"),
                    });
                    break;
                }
            }
        }
        o
    }

    fn shell_builtins(&self) -> Vec<String> {
        self.d
            .option("type", "builtins")
            .and_then(Json::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn b_which(&self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let names: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
        if names.is_empty() {
            o.status = self.d.status(name, "usage").unwrap_or(1);
            if let Some(t) = self.text(name, "usage", BTreeMap::new()) {
                o.stderr = t.into_bytes();
            }
            return o;
        }
        for n in names {
            match self.find_in_path(n) {
                Some(p) => o.stdout.extend_from_slice(format!("{p}\n").as_bytes()),
                None => self.fail(&mut o, name, "not_found", x1("name", n.clone()), 1),
            }
        }
        o
    }

    fn b_type(&self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let builtins = self.shell_builtins();
        for n in args {
            if builtins.iter().any(|b| b == n) {
                self.say(
                    &mut o,
                    name,
                    "builtin",
                    x1("name", n.clone()),
                    0,
                    true,
                    false,
                );
            } else if let Some(p) = self.find_in_path(n) {
                let mut x = x1("name", n.clone());
                x.insert("path", Value::from(p));
                self.say(&mut o, name, "file", x, 0, true, false);
            } else {
                self.fail(&mut o, name, "not_found", x1("name", n.clone()), 1);
            }
        }
        o
    }

    async fn b_command(
        &mut self,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let first = argv.get(1).map(|a| lossy(a));
        match first.as_deref() {
            Some("-v") => {
                let mut o = Outcome::status(0);
                let builtins = self.shell_builtins();
                for a in argv.iter().skip(2).map(|a| lossy(a)) {
                    if builtins.contains(&a) {
                        o.stdout.extend_from_slice(format!("{a}\n").as_bytes());
                    } else if let Some(p) = self.find_in_path(&a) {
                        o.stdout.extend_from_slice(format!("{p}\n").as_bytes());
                    } else {
                        o.status = 1;
                    }
                }
                o
            }
            Some("-V") => {
                let rest: Vec<String> = argv.iter().skip(2).map(|a| lossy(a)).collect();
                self.b_type(name, &rest)
            }
            Some(s) if s.starts_with('-') => self.bad_option(name, s),
            Some(_) => {
                let rest = argv.get(1..).unwrap_or_default().to_vec();
                self.dispatch(rest, stdin, tty, out, io).await
            }
            None => Outcome::default(),
        }
    }

    fn b_sleep(&self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        if args.is_empty() {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
            return o;
        }
        let mut total = 0f64;
        for a in args {
            let (num, mult) = match a.strip_suffix(['s', 'm', 'h', 'd']) {
                Some(n) => (
                    n,
                    match a.chars().last() {
                        Some('m') => 60.0,
                        Some('h') => 3600.0,
                        Some('d') => 86400.0,
                        _ => 1.0,
                    },
                ),
                None => (a.as_str(), 1.0),
            };
            match num.parse::<f64>() {
                Ok(v) if v.is_finite() && v >= 0.0 => total += v * mult,
                _ => {
                    self.fail(&mut o, name, "invalid_number", x1("arg", a.clone()), 1);
                    return o;
                }
            }
        }
        let ms = (total * 1000.0).min(u64::MAX as f64) as u64;
        o.delay_ms = ms.min(self.ctx.limits.max_delay_ms);
        o
    }

    /// Renders text `key`, appending to stderr (`to_err`) or stdout, if `show`; sets the
    /// status from the dialect or `default_status`. A missing shown text is a miss.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn say(
        &self,
        o: &mut Outcome,
        cmd: &str,
        key: &str,
        extra: BTreeMap<&'static str, Value>,
        default_status: i32,
        show: bool,
        to_err: bool,
    ) {
        if show {
            match self.text(cmd, key, extra) {
                Some(t) if to_err => o.stderr.extend_from_slice(t.as_bytes()),
                Some(t) => o.stdout.extend_from_slice(t.as_bytes()),
                None => {
                    if o.missing.is_none() {
                        o.missing = Some(MissReason::MissingText {
                            key: format!("{cmd}.{key}"),
                        });
                    }
                }
            }
        }
        o.status = self.d.status(cmd, key).unwrap_or(default_status);
    }

    // ---------------------------------------------------------------------------------------
    // ls
    // ---------------------------------------------------------------------------------------

    fn user_name(&self, uid: u32, numeric: bool) -> String {
        if !numeric && let Some(u) = self.passwd.iter().find(|u| u.uid == uid) {
            return u.name.clone();
        }
        uid.to_string()
    }

    fn group_name(&self, gid: u32, numeric: bool) -> String {
        if !numeric && let Some(g) = self.groups.iter().find(|g| g.gid == gid) {
            return g.name.clone();
        }
        gid.to_string()
    }

    fn ls_entry(&self, name: &str, m: &FileMeta, o: &Opts) -> Json {
        let spec = &self.d.dialect.ls;
        let now = self.ctx.now_secs();
        let tz_off = self
            .facts
            .get("tz_offset")
            .and_then(Json::as_i64)
            .unwrap_or(0);
        let tz_name = self
            .facts
            .get("tz_name")
            .and_then(Json::as_str)
            .unwrap_or("UTC");
        let recent =
            m.mtime <= now.saturating_add(60) && now.saturating_sub(m.mtime) < spec.recent_secs;
        let fmt = if recent {
            &spec.date_recent
        } else {
            &spec.date_old
        };
        let date = timefmt::strftime(m.mtime, fmt, tz_off, tz_name, &self.d.dialect.locale);
        let numeric = o.has('n');
        let (major, minor) = m.rdev.unwrap_or((0, 0));
        let size = if m.rdev.is_some() {
            format!("{major}, {minor}")
        } else {
            m.size.to_string()
        };
        let classify = match m.kind {
            FileKind::Dir => "/",
            FileKind::Symlink => "@",
            FileKind::Fifo => "|",
            FileKind::Socket => "=",
            _ if m.mode & 0o111 != 0 => "*",
            _ => "",
        };
        let display = if o.has('F') {
            format!("{name}{classify}")
        } else {
            name.to_owned()
        };
        json!({
            "mode": ls::mode_string(m),
            "nlink": m.nlink.to_string(),
            "owner": self.user_name(m.uid, numeric),
            "group": self.group_name(m.gid, numeric),
            "size": size,
            "size_h": ls::human_size(m.size),
            "major": major,
            "minor": minor,
            "date": date,
            "name": name,
            "display": display,
            "target": m.target,
            "kind": m.kind,
            "mtime": m.mtime,
            "inode": m.inode.to_string(),
            "blocks": m.blocks.to_string(),
            "uid": m.uid,
            "gid": m.gid,
        })
    }

    fn ls_render(
        &self,
        name: &str,
        entries: Vec<(String, FileMeta)>,
        opts: &Opts,
        is_dir: bool,
        tty: bool,
        o: &mut Outcome,
    ) {
        let mut entries = entries;
        let sort = self.d.dialect.ls.sort;
        ls::sort_names(&mut entries, |e| e.0.as_str(), sort);
        if opts.has('t') {
            entries.sort_by_key(|e| std::cmp::Reverse(e.1.mtime));
        } else if opts.has('S') {
            entries.sort_by_key(|e| std::cmp::Reverse(e.1.size));
        }
        if opts.has('r') {
            entries.reverse();
        }
        let long = opts.has('l') || opts.has('n');
        if long {
            let rows: Vec<Json> = entries
                .iter()
                .map(|(n, m)| self.ls_entry(n, m, opts))
                .collect();
            let mut widths = serde_json::Map::new();
            for k in [
                "mode", "nlink", "owner", "group", "size", "size_h", "date", "inode", "blocks",
            ] {
                let w = rows
                    .iter()
                    .filter_map(|r| r.get(k).and_then(Json::as_str))
                    .map(|s| s.chars().count())
                    .max()
                    .unwrap_or(0);
                widths.insert(k.to_owned(), json!(w));
            }
            let total: u64 = entries
                .iter()
                .map(|(_, m)| m.blocks)
                .fold(0, u64::saturating_add);
            let flags: serde_json::Map<String, Json> = opts
                .flags
                .iter()
                .map(|(c, _)| (c.to_string(), json!(true)))
                .collect();
            let mut x = BTreeMap::new();
            x.insert("entries", to_value(&rows));
            x.insert("widths", to_value(&widths));
            x.insert("total", Value::from(total));
            x.insert(
                "total_h",
                Value::from(ls::human_size(total.saturating_mul(1024))),
            );
            x.insert("is_dir", Value::from(is_dir));
            x.insert("flags", to_value(&flags));
            let ctx = self.context(x);
            match self
                .d
                .templates
                .render_named(&self.d.dialect.ls.long_template, &ctx)
            {
                Ok(t) => o.stdout.extend_from_slice(t.as_bytes()),
                Err(e) => {
                    self.ctx.render_anomaly(&e.to_string());
                    o.missing = Some(MissReason::RenderFailed {
                        detail: e.to_string(),
                    });
                }
            }
            return;
        }
        let names: Vec<String> = entries
            .iter()
            .map(|(n, m)| {
                let mut s = String::new();
                if opts.has('i') {
                    s.push_str(&format!("{} ", m.inode));
                }
                s.push_str(n);
                if opts.has('F') {
                    let row = self.ls_entry(n, m, opts);
                    if let Some(d) = row.get("display").and_then(Json::as_str) {
                        s = format!("{}{}", s.strip_suffix(n).unwrap_or(&s), d);
                    }
                }
                s
            })
            .collect();
        let _ = name;
        if tty && !opts.has('1') {
            let cols = usize::from(self.size.cols);
            o.stdout.extend_from_slice(
                ls::columns(&names, cols, self.d.dialect.ls.column_gap).as_bytes(),
            );
        } else {
            for n in names {
                o.stdout.extend_from_slice(n.as_bytes());
                o.stdout.push(b'\n');
            }
        }
    }

    fn b_ls(&mut self, name: &str, args: &[String], tty: bool) -> Outcome {
        let opts = match parse_opts(
            args,
            "laAhd1trSinFR",
            "",
            &[
                ("recursive", 'R'),
                ("all", 'a'),
                ("almost-all", 'A'),
                ("human-readable", 'h'),
                ("directory", 'd'),
                ("classify", 'F'),
                ("inode", 'i'),
                ("reverse", 'r'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let operands = if opts.operands.is_empty() {
            vec![".".to_owned()]
        } else {
            opts.operands.clone()
        };
        let long = opts.has('l') || opts.has('n');
        let mut files: Vec<(String, FileMeta)> = Vec::new();
        let mut dirs: Vec<(String, VPath)> = Vec::new();
        for op in &operands {
            let resolved = self
                .path(op)
                .and_then(|p| self.fs.lstat(&p).map(|m| (p, m)));
            let (p, lm) = match resolved {
                Ok(x) => x,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), op, 2);
                    continue;
                }
            };
            let follow =
                lm.kind == FileKind::Symlink && (!long || op.ends_with('/')) && !opts.has('d');
            let m = if follow {
                self.fs.stat(&p).unwrap_or_else(|_| lm.clone())
            } else {
                lm.clone()
            };
            if m.kind == FileKind::Dir && !opts.has('d') {
                dirs.push((op.clone(), p));
            } else {
                files.push((op.clone(), if long { lm } else { m }));
            }
        }
        let status_so_far = o.status;
        let mut groups = 0usize;
        if !files.is_empty() {
            self.ls_render(name, files, &opts, false, tty, &mut o);
            groups += 1;
        }
        let sort = self.d.dialect.ls.sort;
        ls::sort_names(&mut dirs, |d| d.0.as_str(), sort);
        let recursive = opts.has('R') && !opts.has('d');
        let headers = operands.len() > 1 || recursive;
        // A stack: with -R each directory's subdirectories are listed right after it.
        let mut dirs = dirs;
        dirs.reverse();
        let mut budget = self.ctx.limits.max_tree_entries;
        while let Some((op, p)) = dirs.pop() {
            let Ok(dm) = self.fs.stat(&p) else { continue };
            if !self.can(&dm, 4) {
                self.fail_path(&mut o, name, "cannot_open_dir", op.as_str(), 2);
                continue;
            }
            let Ok(list) = self.fs.read_dir(&p) else {
                self.fail_path(&mut o, name, "cannot_open_dir", op.as_str(), 2);
                continue;
            };
            let mut entries: Vec<(String, FileMeta)> = Vec::new();
            if opts.has('a') {
                entries.push((".".into(), dm.clone()));
                let parent = self.fs.stat(&p.parent()).unwrap_or_else(|_| dm.clone());
                entries.push(("..".into(), parent));
            }
            let mut subdirs: Vec<(String, VPath)> = Vec::new();
            for e in list {
                if e.name.starts_with('.') && !opts.has('a') && !opts.has('A') {
                    continue;
                }
                if recursive && e.meta.kind == FileKind::Dir {
                    if budget == 0 {
                        self.ctx.emit(ShellEvent::Anomaly {
                            kind: "tree_limit".into(),
                            detail: name.to_owned(),
                        });
                    } else {
                        budget -= 1;
                        let shown = if op.ends_with('/') {
                            format!("{op}{}", e.name)
                        } else {
                            format!("{op}/{}", e.name)
                        };
                        subdirs.push((shown, p.join(&e.name)));
                    }
                }
                entries.push((e.name, e.meta));
            }
            ls::sort_names(&mut subdirs, |d| d.0.as_str(), sort);
            dirs.extend(subdirs.into_iter().rev());
            if groups > 0 && self.d.dialect.ls.blank_between {
                o.stdout.push(b'\n');
            }
            if headers {
                let ctx = self.context(x1("path", op.clone()));
                match self
                    .d
                    .templates
                    .render_inline(&self.d.dialect.ls.dir_header, &ctx)
                {
                    Ok(h) => o.stdout.extend_from_slice(h.as_bytes()),
                    Err(e) => {
                        self.ctx.render_anomaly(&e.to_string());
                        o.missing = Some(MissReason::RenderFailed {
                            detail: e.to_string(),
                        });
                    }
                }
            }
            self.ls_render(name, entries, &opts, true, tty, &mut o);
            groups += 1;
        }
        if o.status == 0 {
            o.status = status_so_far;
        }
        o
    }

    // ---------------------------------------------------------------------------------------
    // Text utilities
    // ---------------------------------------------------------------------------------------

    fn b_cat(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(args, "", "", &[]) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        o.stdout = self.concat(name, &opts.operands, &stdin, &mut o);
        o
    }

    fn b_head_tail(
        &mut self,
        imp: &str,
        name: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let mut legacy = None;
        let mut rest = Vec::new();
        for a in args {
            match a.strip_prefix('-') {
                Some(n) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => {
                    legacy = Some(n.to_owned())
                }
                _ => rest.push(a.clone()),
            }
        }
        let opts = match parse_opts(&rest, "nqvc", "nc", &[("lines", 'n'), ("bytes", 'c')]) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let default = self.opt_u64(name, "default_lines").unwrap_or(10);
        let amount = if let Some(c) = opts.value('c') {
            c.parse::<usize>()
                .map(text::Amount::Bytes)
                .map_err(|_| c.to_owned())
        } else if let Some(n) = opts.value('n').map(str::to_owned).or(legacy) {
            if let Some(from) = n.strip_prefix('+').filter(|_| imp == "tail") {
                from.parse::<usize>()
                    .map(text::Amount::FromLine)
                    .map_err(|_| n.clone())
            } else {
                n.parse::<usize>()
                    .map(text::Amount::Lines)
                    .map_err(|_| n.clone())
            }
        } else {
            Ok(text::Amount::Lines(usize::try_from(default).unwrap_or(10)))
        };
        let amount = match amount {
            Ok(a) => a,
            Err(bad) => {
                self.fail(&mut o, name, "invalid_number", x1("arg", bad), 1);
                o.missing = Some(MissReason::UnsupportedArguments);
                return o;
            }
        };
        let inputs = self.inputs(name, &opts.operands, &stdin, &mut o);
        let headers = (opts.operands.len() > 1 || opts.has('v')) && !opts.has('q');
        for (i, (path, data)) in inputs.into_iter().enumerate() {
            if headers {
                let shown = match path {
                    Some(p) => p,
                    None => self.stdin_name(name, &mut o),
                };
                let mut x = x1("path", shown);
                x.insert("first", Value::from(i == 0));
                self.say(&mut o, name, "file_header", x, 0, true, false);
            }
            let part = if imp == "head" {
                text::head(&data, amount)
            } else {
                text::tail(&data, amount)
            };
            o.stdout.extend(part);
        }
        o
    }

    fn b_wc(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(
            args,
            "lwcm",
            "",
            &[
                ("lines", 'l'),
                ("words", 'w'),
                ("bytes", 'c'),
                ("chars", 'm'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let any = ['l', 'w', 'c', 'm'].iter().any(|c| opts.has(*c));
        let flags = json!({
            "l": !any || opts.has('l'),
            "w": !any || opts.has('w'),
            "c": !any || opts.has('c'),
            "m": opts.has('m'),
        });
        let inputs = self.inputs(name, &opts.operands, &stdin, &mut o);
        let counts: Vec<(Option<String>, text::WcCounts)> = inputs
            .iter()
            .map(|(p, d)| (p.clone(), text::wc(d)))
            .collect();
        let mut total = text::WcCounts::default();
        for (_, c) in &counts {
            total.lines = total.lines.saturating_add(c.lines);
            total.words = total.words.saturating_add(c.words);
            total.bytes = total.bytes.saturating_add(c.bytes);
            total.chars = total.chars.saturating_add(c.chars);
        }
        let width = [total.lines, total.words, total.bytes, total.chars]
            .iter()
            .map(|n| n.to_string().len())
            .max()
            .unwrap_or(1);
        let status = o.status;
        let multi = counts.len() > 1;
        let rows = counts
            .into_iter()
            .map(|(p, c)| (p, c, false))
            .chain(multi.then_some((None, total, true)));
        for (path, c, is_total) in rows {
            let mut x = BTreeMap::new();
            x.insert("counts", to_value(&c));
            x.insert("flags", to_value(&flags));
            x.insert("path", Value::from(path));
            x.insert("total", Value::from(is_total));
            x.insert("width", Value::from(width));
            x.insert("files", Value::from(multi));
            self.say(&mut o, name, "line", x, 0, true, false);
        }
        o.status = status;
        o
    }

    fn b_grep(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(
            args,
            "ivcnoqEFwsHhlerR",
            "e",
            &[
                ("recursive", 'r'),
                ("dereference-recursive", 'R'),
                ("ignore-case", 'i'),
                ("invert-match", 'v'),
                ("count", 'c'),
                ("line-number", 'n'),
                ("only-matching", 'o'),
                ("quiet", 'q'),
                ("silent", 'q'),
                ("extended-regexp", 'E'),
                ("fixed-strings", 'F'),
                ("word-regexp", 'w'),
                ("no-messages", 's'),
                ("files-with-matches", 'l'),
                ("regexp", 'e'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let mut operands = opts.operands.clone();
        let patterns = opts.values('e');
        let pattern = match patterns.as_slice() {
            [] if operands.is_empty() => {
                self.fail(&mut o, name, "usage", BTreeMap::new(), 2);
                return o;
            }
            [] => operands.remove(0),
            [one] => (*one).to_owned(),
            [first, ..] => {
                o.missing = Some(MissReason::UnsupportedArguments);
                (*first).to_owned()
            }
        };
        let re = match text::matcher(
            &pattern,
            opts.has('F'),
            opts.has('E'),
            opts.has('i'),
            opts.has('w'),
        ) {
            Ok(r) => r,
            Err(_) => {
                self.fail(&mut o, name, "bad_regex", x1("pattern", pattern), 2);
                return o;
            }
        };
        let recursive = opts.has('r') || opts.has('R');
        let mut walked = false;
        if recursive {
            let (files, any_dir) = self.expand_trees(name, &operands, opts.has('R'));
            walked = any_dir;
            operands = files;
        }
        let mut err = Outcome::default();
        let inputs = self.inputs(name, &operands, &stdin, &mut err);
        if !opts.has('s') {
            o.stderr.extend(err.stderr);
        }
        if o.missing.is_none() {
            o.missing = err.missing;
        }
        let prefix = ((operands.len() > 1 || walked) && !opts.has('h')) || opts.has('H');
        let go = text::GrepOpts {
            invert: opts.has('v'),
            count: opts.has('c'),
            line_numbers: opts.has('n'),
            only_matching: opts.has('o'),
            quiet: opts.has('q') || opts.has('l'),
        };
        let mut selected = 0u64;
        for (path, data) in inputs {
            let shown = match path {
                Some(p) => p,
                None if prefix || opts.has('l') => self.stdin_name(name, &mut o),
                None => String::new(),
            };
            let (text_out, n) = grep_one(&data, &re, go, prefix.then_some(shown.as_bytes()));
            selected = selected.saturating_add(n);
            if opts.has('l') && n > 0 && !opts.has('q') {
                o.stdout.extend_from_slice(shown.as_bytes());
                o.stdout.push(b'\n');
            }
            o.stdout.extend(text_out);
            if o.stdout.len() > self.ctx.limits.max_output_bytes {
                break;
            }
        }
        o.status = if err.status != 0 && !(opts.has('q') && selected > 0) {
            self.d.status(name, "error").unwrap_or(2)
        } else if selected > 0 {
            0
        } else {
            1
        };
        o
    }

    fn b_sort(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(
            args,
            "rnu",
            "",
            &[("reverse", 'r'), ("numeric-sort", 'n'), ("unique", 'u')],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let all = self.concat(name, &opts.operands, &stdin, &mut o);
        o.stdout = text::sort(
            &all,
            text::SortOpts {
                reverse: opts.has('r'),
                numeric: opts.has('n'),
                unique: opts.has('u'),
            },
        );
        o
    }

    fn b_uniq(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(
            args,
            "cdu",
            "",
            &[("count", 'c'), ("repeated", 'd'), ("unique", 'u')],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        // `uniq IN OUT` (writing to OUT) is not emulated.
        if let Some(extra) = opts.operands.get(1) {
            return self.bad_option(name, extra);
        }
        let all = self.concat(name, &opts.operands, &stdin, &mut o);
        let fmt = self
            .d
            .option(name, "count_format")
            .and_then(Json::as_str)
            .map(str::to_owned);
        for (n, l) in text::uniq_runs(&all) {
            if (opts.has('d') && n < 2) || (opts.has('u') && n > 1) {
                continue;
            }
            if opts.has('c') {
                match &fmt {
                    Some(f) => o.stdout.extend(printf::printf(
                        f.as_bytes(),
                        &[n.to_string().into_bytes()],
                        4096,
                    )),
                    None => {
                        o.missing = Some(MissReason::MissingText {
                            key: format!("{name}.count_format"),
                        });
                    }
                }
            }
            o.stdout.extend_from_slice(l);
            o.stdout.push(b'\n');
        }
        o
    }

    fn b_cut(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(
            args,
            "dfcb",
            "dfcb",
            &[
                ("delimiter", 'd'),
                ("fields", 'f'),
                ("characters", 'c'),
                ("bytes", 'b'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let (spec, delim) = if let Some(f) = opts.value('f') {
            let d = opts.value('d').map_or(Some(b'\t'), |d| d.bytes().next());
            (f, d)
        } else if let Some(c) = opts.value('c').or(opts.value('b')) {
            (c, None)
        } else {
            self.fail(&mut o, name, "usage", BTreeMap::new(), 1);
            return o;
        };
        let Some(list) = text::parse_list(spec) else {
            self.fail(&mut o, name, "invalid_list", x1("list", spec.to_owned()), 1);
            return o;
        };
        let all = self.concat(name, &opts.operands, &stdin, &mut o);
        o.stdout = text::cut(&all, &list, delim);
        o
    }

    fn b_tr(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(args, "d", "", &[("delete", 'd')]) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let delete = opts.has('d');
        let (set1, set2) = match (opts.operands.first(), opts.operands.get(1)) {
            (Some(a), None) if delete => (a.clone(), None),
            (Some(a), Some(b)) if !delete => (a.clone(), Some(b.clone())),
            _ => {
                self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
                return o;
            }
        };
        let data = stdin.unwrap_or_default();
        o.stdout = text::tr(
            &data,
            set1.as_bytes(),
            set2.as_ref().map(|s| s.as_bytes()),
            delete,
        );
        o
    }

    /// `awk [-F fs] [-v var=value]... [-f progfile | 'program'] [operand...]`, interpreted
    /// by [`awk`](super::awk) under `max_awk_steps`. Programs using what the interpreter
    /// lacks (user functions, `getline`, redirections) are misses. Error texts: `usage`,
    /// `division_by_zero`, `limit` (optional: without it the output stops silently).
    fn b_awk(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let mut o = Outcome::default();
        let mut field_sep: Option<Vec<u8>> = None;
        let mut assigns: Vec<(String, Vec<u8>)> = Vec::new();
        let mut prog_files: Vec<String> = Vec::new();
        let mut i = 0usize;
        // Options end at the program text (POSIX).
        while let Some(a) = args.get(i) {
            if a == "--" {
                i += 1;
                break;
            }
            let Some(rest) = a.strip_prefix('-').filter(|r| !r.is_empty()) else {
                break;
            };
            let (flag, inline) = match rest.char_indices().nth(1) {
                Some((pos, _)) => (rest.get(..pos).unwrap_or(rest), rest.get(pos..)),
                None => (rest, None),
            };
            if !matches!(flag, "F" | "v" | "f") {
                return self.bad_option(name, a);
            }
            let value = match inline {
                Some(v) => v.to_owned(),
                None => {
                    i += 1;
                    match args.get(i) {
                        Some(v) => v.clone(),
                        None => return self.bad_option(name, a),
                    }
                }
            };
            match flag {
                "F" => field_sep = Some(value.into_bytes()),
                "v" => match awk::is_assignment(&value) {
                    Some(kv) => assigns.push(kv),
                    None => {
                        o.missing = Some(MissReason::UnsupportedArguments);
                        return o;
                    }
                },
                _ => prog_files.push(value),
            }
            i += 1;
        }
        let rest = args.get(i..).unwrap_or_default();
        let (prog_text, operands) = if prog_files.is_empty() {
            let Some(p) = rest.first() else {
                self.fail(&mut o, name, "usage", BTreeMap::new(), 2);
                return o;
            };
            (p.clone(), rest.get(1..).unwrap_or_default())
        } else {
            let mut text = String::new();
            for f in &prog_files {
                match self.read_file(f) {
                    Ok(d) => {
                        text.push_str(&String::from_utf8_lossy(&d));
                        text.push('\n');
                    }
                    Err(e) => {
                        self.fail_path(&mut o, name, e.key(), f, 2);
                        return o;
                    }
                }
            }
            (text, rest)
        };
        let lim = awk::AwkLimits {
            max_steps: self.ctx.limits.max_awk_steps,
            max_string: self.ctx.limits.max_variable_bytes.max(1024),
            max_output: self.ctx.limits.max_output_bytes,
            max_array_entries: self.ctx.limits.max_awk_entries.max(16),
            max_depth: self.ctx.limits.max_syntax_depth,
            max_memory: self.ctx.limits.max_awk_memory,
        };
        let program = match awk::parse(&prog_text, lim.max_depth) {
            Ok(p) => p,
            Err(_) => {
                o.missing = Some(MissReason::UnsupportedArguments);
                return o;
            }
        };
        // Operands: assignments and inputs, read lazily in order. Reads are bounded by
        // `max_file_bytes` in total.
        let mut sources = Vec::new();
        let mut budget = self.ctx.limits.max_file_bytes;
        let mut any_input = false;
        for op in operands {
            if let Some((k, v)) = awk::is_assignment(op) {
                sources.push(awk::AwkSource::Assign(k, v));
                continue;
            }
            any_input = true;
            if op == "-" {
                let d = stdin.clone().unwrap_or_default();
                budget = budget.saturating_sub(d.len());
                sources.push(awk::AwkSource::Input {
                    name: None,
                    data: d,
                });
                continue;
            }
            match self.read_file(op) {
                Ok(mut d) => {
                    d.truncate(budget);
                    budget = budget.saturating_sub(d.len());
                    sources.push(awk::AwkSource::Input {
                        name: Some(op.clone()),
                        data: d,
                    });
                }
                Err(e) => {
                    sources.push(awk::AwkSource::Unreadable {
                        name: op.clone(),
                        key: e.key(),
                    });
                    break;
                }
            }
        }
        if !any_input {
            sources.push(awk::AwkSource::Input {
                name: None,
                data: stdin.unwrap_or_default(),
            });
        }
        let mut argv = vec![name.to_owned()];
        argv.extend(operands.iter().cloned());
        let env = awk::AwkEnv {
            argv,
            environ: self
                .vars
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            assigns,
            field_sep,
            now: self.ctx.now_secs(),
        };
        let run = awk::run(&program, sources, &env, lim);
        o.stdout = run.stdout;
        o.status = run.status;
        match run.error {
            None => {}
            Some(awk::AwkError::Unsupported(_) | awk::AwkError::Runtime(_)) => {
                o.stdout.clear();
                o.missing = Some(MissReason::UnsupportedArguments);
            }
            Some(awk::AwkError::DivisionByZero) => {
                self.fail(&mut o, name, "division_by_zero", BTreeMap::new(), 2);
            }
            Some(awk::AwkError::Unreadable { name: f, key }) => {
                self.fail_path(&mut o, name, key, &f, 2);
            }
            Some(awk::AwkError::Limit(what)) => {
                self.ctx.emit(ShellEvent::Anomaly {
                    kind: "awk_limit".into(),
                    detail: what.to_owned(),
                });
                if self.d.text(name, "limit").is_some() {
                    self.fail(&mut o, name, "limit", x1("what", what), 2);
                } else {
                    o.status = self.d.status(name, "limit").unwrap_or(2);
                }
            }
        }
        o
    }

    fn b_base64(&mut self, name: &str, args: &[String], stdin: Option<Vec<u8>>) -> Outcome {
        let opts = match parse_opts(
            args,
            "dwi",
            "w",
            &[("decode", 'd'), ("wrap", 'w'), ("ignore-garbage", 'i')],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let data = self.concat(
            name,
            opts.operands.get(..1).unwrap_or_default(),
            &stdin,
            &mut o,
        );
        if opts.has('d') {
            let clean: Vec<u8> = data
                .into_iter()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            let engine = base64::engine::GeneralPurpose::new(
                &base64::alphabet::STANDARD,
                base64::engine::GeneralPurposeConfig::new()
                    .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
            );
            match engine.decode(&clean) {
                Ok(d) => o.stdout = d,
                Err(_) => self.fail(&mut o, name, "invalid_input", BTreeMap::new(), 1),
            }
            return o;
        }
        let wrap = match opts.value('w') {
            Some(w) => match w.parse::<usize>() {
                Ok(w) => w,
                Err(_) => {
                    self.fail(&mut o, name, "invalid_wrap", x1("arg", w.to_owned()), 1);
                    return o;
                }
            },
            None => match self
                .opt_u64(name, "wrap")
                .and_then(|w| usize::try_from(w).ok())
            {
                Some(w) => w,
                None => {
                    o.missing = Some(MissReason::MissingText {
                        key: format!("{name}.wrap"),
                    });
                    76
                }
            },
        };
        let enc = base64::engine::general_purpose::STANDARD.encode(&data);
        if wrap == 0 {
            o.stdout = enc.into_bytes();
            if !o.stdout.is_empty() {
                o.stdout.push(b'\n');
            }
        } else {
            for chunk in enc.as_bytes().chunks(wrap) {
                o.stdout.extend_from_slice(chunk);
                o.stdout.push(b'\n');
            }
        }
        o
    }

    // ---------------------------------------------------------------------------------------
    // File manipulation
    // ---------------------------------------------------------------------------------------

    fn parent_writable(&self, p: &VPath) -> Result<(), FsError> {
        let parent = self.fs.stat(&p.parent())?;
        if parent.kind != FileKind::Dir {
            return Err(FsError::NotADirectory);
        }
        if !self.can(&parent, 2) {
            return Err(FsError::PermissionDenied);
        }
        Ok(())
    }

    fn b_touch(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(args, "c", "", &[("no-create", 'c')]) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        if opts.operands.is_empty() {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
        }
        let now = self.ctx.now_secs();
        for f in &opts.operands {
            let r = self.path(f).and_then(|p| match self.fs.stat(&p) {
                Ok(m) if self.can(&m, 2) || m.uid == self.user.uid => self.fs.set_mtime(&p, now),
                Ok(_) => Err(FsError::PermissionDenied),
                Err(FsError::NotFound) if opts.has('c') => Ok(()),
                Err(FsError::NotFound) => {
                    self.write_file(f, b"", true, WriteCause::Touch).map(|_| ())
                }
                Err(e) => Err(e),
            });
            if let Err(e) = r {
                self.fail_path(&mut o, name, e.key(), f, 1);
            }
        }
        o
    }

    fn b_mkdir(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(args, "pm", "m", &[("parents", 'p'), ("mode", 'm')]) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        if opts.operands.is_empty() {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
        }
        let mode = match opts.value('m') {
            Some(m) => match apply_mode(m, 0o777, self.umask, true) {
                Some(m) => Some(m),
                None => {
                    self.fail(&mut o, name, "invalid_mode", x1("mode", m.to_owned()), 1);
                    return o;
                }
            },
            None => None,
        };
        for f in &opts.operands {
            let p = match self.path(f) {
                Ok(p) => p,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    continue;
                }
            };
            let targets: Vec<VPath> = if opts.has('p') {
                let comps = p.components().to_vec();
                (1..=comps.len())
                    .map(|n| {
                        comps
                            .get(..n)
                            .unwrap_or_default()
                            .iter()
                            .fold(VPath::root(), |acc, c| acc.join(c))
                    })
                    .collect()
            } else {
                vec![p.clone()]
            };
            let mut failed = false;
            for t in targets {
                match self.fs.stat(&t) {
                    Ok(m) if m.kind == FileKind::Dir && opts.has('p') => continue,
                    Ok(_) => {
                        let key = if opts.has('p') {
                            "not_a_directory"
                        } else {
                            "file_exists"
                        };
                        self.fail_path(&mut o, name, key, f, 1);
                        failed = true;
                        break;
                    }
                    Err(FsError::NotFound) => {}
                    Err(e) => {
                        self.fail_path(&mut o, name, e.key(), f, 1);
                        failed = true;
                        break;
                    }
                }
                let who = self.creator(0o777);
                let r = self
                    .parent_writable(&t)
                    .and_then(|()| self.fs.mkdir(&t, who));
                if let Err(e) = r {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    failed = true;
                    break;
                }
                self.ctx.emit(ShellEvent::FileWritten {
                    path: t.to_string(),
                    bytes: 0,
                    sha256: String::new(),
                    cause: WriteCause::Mkdir,
                });
            }
            if !failed && let Some(m) = mode {
                let _ = self.fs.set_mode(&p, m);
            }
        }
        o
    }

    fn b_rm(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(args, "rRf", "", &[("recursive", 'r'), ("force", 'f')]) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let recursive = opts.has('r') || opts.has('R');
        let force = opts.has('f');
        if opts.operands.is_empty() && !force {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
        }
        for f in &opts.operands {
            let p = match self.path(f) {
                Ok(p) => p,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    continue;
                }
            };
            if p.is_root() && recursive {
                self.fail_path(&mut o, name, "preserve_root", f, 1);
                continue;
            }
            let m = match self.fs.lstat(&p) {
                Ok(m) => m,
                Err(FsError::NotFound) if force => continue,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    continue;
                }
            };
            if m.kind == FileKind::Dir && !recursive {
                self.fail_path(&mut o, name, "is_a_directory", f, 1);
                continue;
            }
            let r = self
                .parent_writable(&p)
                .and_then(|()| self.fs.remove(&p, recursive));
            match r {
                Ok(()) => self.ctx.emit(ShellEvent::FileDeleted {
                    path: p.to_string(),
                }),
                Err(e) => self.fail_path(&mut o, name, e.key(), f, 1),
            }
        }
        o
    }

    fn b_rmdir(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(args, "", "", &[]) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        if opts.operands.is_empty() {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
        }
        for f in &opts.operands {
            let r = self.path(f).and_then(|p| {
                self.parent_writable(&p)?;
                self.fs.remove_dir(&p)?;
                Ok(p)
            });
            match r {
                Ok(p) => self.ctx.emit(ShellEvent::FileDeleted {
                    path: p.to_string(),
                }),
                Err(e) => self.fail_path(&mut o, name, e.key(), f, 1),
            }
        }
        o
    }

    /// Destination for `cp`/`mv`: inside `dest` when it is a directory.
    fn dest_path(&self, src: &str, dest: &str) -> Result<VPath, FsError> {
        let d = self.path(dest)?;
        match self.fs.stat(&d) {
            Ok(m) if m.kind == FileKind::Dir => {
                let s = self.path(src)?;
                Ok(d.join(s.file_name().unwrap_or_default()))
            }
            _ => Ok(d),
        }
    }

    fn b_cp(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(
            args,
            "fprRad",
            "",
            &[("force", 'f'), ("recursive", 'r'), ("archive", 'a')],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let recursive = opts.has('r') || opts.has('R') || opts.has('a');
        let keep = opts.has('p') || opts.has('a');
        let mut o = Outcome::default();
        let Some((dest, srcs)) = opts.operands.split_last().filter(|(_, s)| !s.is_empty()) else {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
            return o;
        };
        let mut budget = self.ctx.limits.max_tree_entries;
        for s in srcs {
            let src_meta = match self.path(s).and_then(|p| self.fs.stat(&p)) {
                Ok(m) => m,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), s, 1);
                    continue;
                }
            };
            if src_meta.kind == FileKind::Dir {
                if recursive {
                    self.copy_tree(name, s, dest, keep, &mut budget, &mut o);
                } else {
                    self.fail_path(&mut o, name, "omitting_directory", s, 1);
                }
                continue;
            }
            let data = match self.read_file(s) {
                Ok(d) => d,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), s, 1);
                    continue;
                }
            };
            let r = self.dest_path(s, dest).and_then(|d| {
                let ds = d.to_string();
                self.write_file(&ds, &data, false, WriteCause::Copy)
            });
            match r {
                Ok(d) => {
                    let _ = self.fs.set_mode(&d, src_meta.mode & 0o7777 & !self.umask);
                }
                Err(e) => self.fail_path(&mut o, name, e.key(), dest, 1),
            }
        }
        o
    }

    /// `cp -r` of directory `src` to `dest` (into it when it is a directory). Symbolic
    /// links are copied as links; a copy into the source's own tree is refused.
    fn copy_tree(
        &mut self,
        name: &str,
        src: &str,
        dest: &str,
        keep: bool,
        budget: &mut usize,
        o: &mut Outcome,
    ) {
        let (sp, dp) = match self.path(src).and_then(|sp| {
            let dp = match self
                .path(dest)
                .and_then(|d| self.fs.stat(&d).map(|m| (d, m)))
            {
                Ok((d, m)) if m.kind == FileKind::Dir => d.join(sp.file_name().unwrap_or_default()),
                Ok(_) => return Err(FsError::NotADirectory),
                Err(FsError::NotFound) => self.path(dest)?,
                Err(e) => return Err(e),
            };
            Ok((sp, dp))
        }) {
            Ok(x) => x,
            Err(e) => {
                self.fail_path(o, name, e.key(), dest, 1);
                return;
            }
        };
        if dp.starts_with(&sp) {
            self.fail_path(o, name, "invalid_argument", dest, 1);
            return;
        }
        let mut stack = vec![(sp, dp)];
        while let Some((from, to)) = stack.pop() {
            if *budget == 0 {
                self.ctx.emit(ShellEvent::Anomaly {
                    kind: "tree_limit".into(),
                    detail: name.to_owned(),
                });
                return;
            }
            *budget -= 1;
            let meta = match self.fs.lstat(&from) {
                Ok(m) => m,
                Err(e) => {
                    self.fail_path(o, name, e.key(), &from.to_string(), 1);
                    continue;
                }
            };
            let to_s = to.to_string();
            match meta.kind {
                FileKind::Dir => {
                    let entries = match self.fs.read_dir(&from) {
                        Ok(v) => v,
                        Err(e) => {
                            self.fail_path(o, name, e.key(), &from.to_string(), 1);
                            continue;
                        }
                    };
                    let made = match self.fs.stat(&to) {
                        Ok(m) if m.kind == FileKind::Dir => Ok(()),
                        Ok(_) => Err(FsError::Exists),
                        Err(_) => self.parent_writable(&to).and_then(|()| {
                            let who = self.creator(meta.mode & 0o7777);
                            self.fs.mkdir(&to, who)
                        }),
                    };
                    if let Err(e) = made {
                        self.fail_path(o, name, e.key(), &to_s, 1);
                        continue;
                    }
                    if keep {
                        let _ = self.fs.set_mode(&to, meta.mode & 0o7777);
                        let _ = self.fs.set_mtime(&to, meta.mtime);
                    }
                    for e in entries.into_iter().rev() {
                        stack.push((from.join(&e.name), to.join(&e.name)));
                    }
                }
                FileKind::Symlink => {
                    let target = meta.target.clone().unwrap_or_default();
                    let r = self.parent_writable(&to).and_then(|()| {
                        let who = self.creator(0o777);
                        self.fs.symlink(&target, &to, who)
                    });
                    if let Err(e) = r {
                        self.fail_path(o, name, e.key(), &to_s, 1);
                    }
                }
                _ => {
                    let data = match self.fs.read(&from, self.ctx.limits.max_file_bytes) {
                        Ok(d) => d,
                        Err(e) => {
                            self.fail_path(o, name, e.key(), &from.to_string(), 1);
                            continue;
                        }
                    };
                    match self.write_file(&to_s, &data, false, WriteCause::Copy) {
                        Ok(d) => {
                            let mode = if keep {
                                meta.mode & 0o7777
                            } else {
                                meta.mode & 0o7777 & !self.umask
                            };
                            let _ = self.fs.set_mode(&d, mode);
                            if keep {
                                let _ = self.fs.set_mtime(&d, meta.mtime);
                            }
                        }
                        Err(e) => self.fail_path(o, name, e.key(), &to_s, 1),
                    }
                }
            }
        }
    }

    fn b_mv(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(args, "f", "", &[("force", 'f')]) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let Some((dest, srcs)) = opts.operands.split_last().filter(|(_, s)| !s.is_empty()) else {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
            return o;
        };
        for s in srcs {
            let r = self.path(s).and_then(|sp| {
                self.fs.lstat(&sp)?;
                let dp = self.dest_path(s, dest)?;
                self.parent_writable(&sp)?;
                self.parent_writable(&dp)?;
                self.fs.rename(&sp, &dp)?;
                Ok((sp, dp))
            });
            match r {
                Ok((sp, dp)) => {
                    self.ctx.emit(ShellEvent::FileDeleted {
                        path: sp.to_string(),
                    });
                    let data = self
                        .fs
                        .read(&dp, self.ctx.limits.max_file_bytes)
                        .unwrap_or_default();
                    self.ctx.emit(ShellEvent::FileWritten {
                        path: dp.to_string(),
                        bytes: data.len() as u64,
                        sha256: hex::encode(Sha256::digest(&data)),
                        cause: WriteCause::Move,
                    });
                }
                Err(e) => self.fail_path(&mut o, name, e.key(), s, 1),
            }
        }
        o
    }

    fn b_chmod(&mut self, name: &str, args: &[String]) -> Outcome {
        // Symbolic modes such as `-x` look like options: take the first operand verbatim.
        let mut o = Outcome::default();
        let mut it = args.iter().filter(|a| a.as_str() != "--").peekable();
        let mut recursive = false;
        while let Some(a) = it.peek() {
            match a.as_str() {
                "-R" | "--recursive" => recursive = true,
                "-f" | "-v" | "-c" | "--silent" | "--quiet" | "--verbose" => {
                    return self.bad_option(name, a);
                }
                _ => break,
            }
            it.next();
        }
        let Some(spec) = it.next().cloned() else {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
            return o;
        };
        let operands: Vec<String> = it.cloned().collect();
        if operands.is_empty() {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
            return o;
        }
        // With -R, every operand expands to its tree (links inside are not followed).
        let mut files: Vec<(String, Option<VPath>)> = Vec::new();
        let mut budget = self.ctx.limits.max_tree_entries;
        for f in &operands {
            files.push((f.clone(), None));
            if !recursive {
                continue;
            }
            let Ok(root) = self.path(f) else { continue };
            if !self.fs.stat(&root).is_ok_and(|m| m.kind == FileKind::Dir) {
                continue;
            }
            let mut stack = vec![root];
            while let Some(d) = stack.pop() {
                let Ok(entries) = self.fs.read_dir(&d) else {
                    continue;
                };
                for e in entries {
                    if budget == 0 {
                        break;
                    }
                    budget -= 1;
                    let p = d.join(&e.name);
                    if e.meta.kind == FileKind::Dir {
                        stack.push(p.clone());
                    }
                    if e.meta.kind != FileKind::Symlink {
                        files.push((p.to_string(), Some(p)));
                    }
                }
            }
        }
        if budget == 0 {
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "tree_limit".into(),
                detail: name.to_owned(),
            });
        }
        for (f, known) in &files {
            let r = match known {
                Some(p) => self.fs.stat(p).map(|m| (p.clone(), m)),
                None => self.path(f).and_then(|p| self.fs.stat(&p).map(|m| (p, m))),
            };
            let (p, m) = match r {
                Ok(x) => x,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    continue;
                }
            };
            let Some(new) = apply_mode(&spec, m.mode, self.umask, m.kind == FileKind::Dir) else {
                self.fail(&mut o, name, "invalid_mode", x1("mode", spec.clone()), 1);
                return o;
            };
            if self.user.uid != 0 && m.uid != self.user.uid {
                self.fail_path(&mut o, name, "not_permitted", f, 1);
                continue;
            }
            match self.fs.set_mode(&p, new) {
                Ok(()) => self.ctx.emit(ShellEvent::FileModeChanged {
                    path: p.to_string(),
                    mode: new,
                }),
                Err(e) => self.fail_path(&mut o, name, e.key(), f, 1),
            }
        }
        o
    }

    fn b_ln(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(
            args,
            "sfLP",
            "",
            &[
                ("symbolic", 's'),
                ("force", 'f'),
                ("logical", 'L'),
                ("physical", 'P'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let (target, link) = match opts.operands.as_slice() {
            [t] => (t.clone(), t.rsplit('/').next().unwrap_or(t).to_owned()),
            [t, l] => (t.clone(), l.clone()),
            _ => {
                if !opts.has('s') && !self.fs.supports_links() {
                    o.missing = Some(MissReason::UnsupportedArguments);
                    return o;
                }
                self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
                return o;
            }
        };
        if !opts.has('s') {
            if !self.fs.supports_links() {
                o.missing = Some(MissReason::UnsupportedArguments);
                return o;
            }
            self.ln_hard(name, &opts, &target, &link, &mut o);
            return o;
        }
        let r = self.dest_path(&target, &link).and_then(|lp| {
            if opts.has('f') && self.fs.lstat(&lp).is_ok() {
                self.fs.remove(&lp, false)?;
            }
            self.parent_writable(&lp)?;
            let who = self.creator(0o777);
            self.fs.symlink(&target, &lp, who)?;
            Ok(lp)
        });
        match r {
            Ok(lp) => self.ctx.emit(ShellEvent::FileWritten {
                path: lp.to_string(),
                bytes: target.len() as u64,
                sha256: hex::encode(Sha256::digest(target.as_bytes())),
                cause: WriteCause::Builtin,
            }),
            Err(e) => self.fail_path(&mut o, name, e.key(), &link, 1),
        }
        o
    }

    /// `ln` without `-s`: a hard link. Errors use the texts `hard_link_<error>` when the
    /// dialect has them (the source is named for source errors, the link otherwise), else
    /// the plain error texts; a directory source uses `hard_link_dir`.
    fn ln_hard(&mut self, name: &str, opts: &Opts, target: &str, link: &str, o: &mut Outcome) {
        enum Fail {
            Source(FsError),
            Dest(FsError),
            Dir,
        }
        let r = (|| {
            let mut src = self.path(target).map_err(Fail::Source)?;
            if opts.has('L') {
                src = self.fs.canonicalize(&src).map_err(Fail::Source)?;
            }
            let m = self.fs.lstat(&src).map_err(Fail::Source)?;
            if m.kind == FileKind::Dir {
                return Err(Fail::Dir);
            }
            let lp = self.dest_path(target, link).map_err(Fail::Dest)?;
            if self.fs.lstat(&lp).is_ok() {
                if !opts.has('f') {
                    return Err(Fail::Dest(FsError::Exists));
                }
                if lp == src {
                    // `ln -f a a`: the same file.
                    return Err(Fail::Dest(FsError::Invalid));
                }
                self.fs.remove(&lp, false).map_err(Fail::Dest)?;
            }
            self.parent_writable(&lp).map_err(Fail::Dest)?;
            self.fs.link(&src, &lp).map_err(Fail::Dest)?;
            Ok((lp, m))
        })();
        match r {
            Ok((lp, m)) => {
                let data = if m.kind == FileKind::File {
                    self.fs
                        .read(&lp, self.ctx.limits.max_file_bytes)
                        .unwrap_or_default()
                } else {
                    m.target.clone().unwrap_or_default().into_bytes()
                };
                self.ctx.emit(ShellEvent::FileWritten {
                    path: lp.to_string(),
                    bytes: data.len() as u64,
                    sha256: hex::encode(Sha256::digest(&data)),
                    cause: WriteCause::Builtin,
                });
            }
            Err(Fail::Dir) => self.fail_path(o, name, "hard_link_dir", target, 1),
            Err(Fail::Source(e)) => {
                let key = self.hard_link_key(name, e);
                self.fail_path(o, name, &key, target, 1);
            }
            Err(Fail::Dest(e)) => {
                let key = self.hard_link_key(name, e);
                let mut x = x1("path", link.to_owned());
                x.insert("target", Value::from(target.to_owned()));
                self.fail(o, name, &key, x, 1);
            }
        }
    }

    fn hard_link_key(&self, cmd: &str, e: FsError) -> String {
        let specific = format!("hard_link_{}", e.key());
        if self.d.text(cmd, &specific).is_some() {
            specific
        } else {
            e.key().to_owned()
        }
    }

    // ---------------------------------------------------------------------------------------
    // stat
    // ---------------------------------------------------------------------------------------

    /// `stat [-L] [-t] [-c FORMAT | --printf FORMAT] FILE...`. Without a format the
    /// dialect's `stat.default` text is rendered per file; `-t` uses the format of option
    /// `stat.terse_format`. Directives are interpreted by [`Self::stat_format`].
    fn b_stat(&mut self, name: &str, args: &[String]) -> Outcome {
        let opts = match parse_opts(
            args,
            "Lct",
            "cp",
            &[
                ("dereference", 'L'),
                ("format", 'c'),
                ("printf", 'p'),
                ("terse", 't'),
            ],
        ) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let printf_fmt = opts.value('p').map(str::to_owned);
        let operands = opts.operands.clone();
        let mut o = Outcome::default();
        if operands.is_empty() {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
            return o;
        }
        let format: Option<(String, bool)> = if let Some(p) = printf_fmt {
            Some((lossy(&printf::echo_escapes(p.as_bytes(), true).0), false))
        } else if let Some(c) = opts.value('c') {
            Some((c.to_owned(), true))
        } else if opts.has('t') {
            match self
                .d
                .option(name, "terse_format")
                .and_then(Json::as_str)
                .map(str::to_owned)
            {
                Some(f) => Some((f, true)),
                None => {
                    o.missing = Some(MissReason::UnsupportedArguments);
                    return o;
                }
            }
        } else {
            None
        };
        let mut status = 0;
        for f in &operands {
            let r = self.path(f).and_then(|p| {
                if opts.has('L') {
                    self.fs.stat(&p)
                } else {
                    self.fs.lstat(&p)
                }
            });
            let m = match r {
                Ok(m) => m,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    status = o.status;
                    continue;
                }
            };
            match &format {
                Some((fmt, newline)) => match self.stat_format(name, fmt, f, &m) {
                    Some(mut line) => {
                        if *newline {
                            line.push('\n');
                        }
                        o.stdout.extend_from_slice(line.as_bytes());
                    }
                    None => {
                        o.missing = Some(MissReason::UnsupportedArguments);
                        return o;
                    }
                },
                None => {
                    let ctx = self.stat_context(name, f, &m);
                    self.say(&mut o, name, "default", ctx, 0, true, false);
                    if o.missing.is_some() {
                        return o;
                    }
                }
            }
        }
        o.status = status;
        o
    }

    /// Time of a stat field, formatted with option `stat.time_format` (`strftime`).
    fn stat_time(&self, cmd: &str, t: i64) -> Option<String> {
        let fmt = self.d.option(cmd, "time_format").and_then(Json::as_str)?;
        let tz_off = self
            .facts
            .get("tz_offset")
            .and_then(Json::as_i64)
            .unwrap_or(0);
        let tz_name = self
            .facts
            .get("tz_name")
            .and_then(Json::as_str)
            .unwrap_or("UTC");
        Some(timefmt::strftime(
            t,
            fmt,
            tz_off,
            tz_name,
            &self.d.dialect.locale,
        ))
    }

    /// The dialect's name of a file kind (`stat.kind_<kind>`, `stat.kind_empty_file`).
    fn stat_kind(&self, cmd: &str, m: &FileMeta) -> Option<String> {
        let k = match m.kind {
            FileKind::File if m.size == 0 => "kind_empty_file",
            FileKind::File => "kind_file",
            FileKind::Dir => "kind_dir",
            FileKind::Symlink => "kind_symlink",
            FileKind::CharDevice => "kind_char_device",
            FileKind::BlockDevice => "kind_block_device",
            FileKind::Fifo => "kind_fifo",
            FileKind::Socket => "kind_socket",
        };
        self.text(cmd, k, BTreeMap::new())
    }

    fn stat_type_bits(m: &FileMeta) -> u32 {
        match m.kind {
            FileKind::File => 0o100000,
            FileKind::Dir => 0o040000,
            FileKind::Symlink => 0o120000,
            FileKind::CharDevice => 0o020000,
            FileKind::BlockDevice => 0o060000,
            FileKind::Fifo => 0o010000,
            FileKind::Socket => 0o140000,
        }
    }

    /// Context of the `stat.default` text.
    fn stat_context(&self, cmd: &str, file: &str, m: &FileMeta) -> BTreeMap<&'static str, Value> {
        let unit = self.opt_u64(cmd, "block_unit").unwrap_or(512).max(1);
        let blocks = m.blocks.saturating_mul(1024) / unit;
        let (major, minor) = m.rdev.unwrap_or((0, 0));
        let time = self.stat_time(cmd, m.mtime);
        let mut x = BTreeMap::new();
        x.insert("file", Value::from(file.to_owned()));
        x.insert("target", Value::from(m.target.clone()));
        x.insert("size", Value::from(m.size));
        x.insert("blocks", Value::from(blocks));
        x.insert("io_block", Value::from(self.opt_u64(cmd, "io_block")));
        x.insert("device", Value::from(self.opt_u64(cmd, "device")));
        x.insert("kind", Value::from(self.stat_kind(cmd, m)));
        x.insert("inode", Value::from(m.inode));
        x.insert("nlink", Value::from(m.nlink));
        x.insert(
            "mode_octal",
            Value::from(format!("{:04o}", m.mode & 0o7777)),
        );
        x.insert("mode_string", Value::from(ls::mode_string(m)));
        x.insert("uid", Value::from(m.uid));
        x.insert("gid", Value::from(m.gid));
        x.insert("owner", Value::from(self.user_name(m.uid, false)));
        x.insert("group", Value::from(self.group_name(m.gid, false)));
        x.insert("is_device", Value::from(m.rdev.is_some()));
        x.insert("major", Value::from(major));
        x.insert("minor", Value::from(minor));
        x.insert("mtime", Value::from(m.mtime));
        x.insert("time", Value::from(time));
        x
    }

    /// Expands a `stat -c` format. `None` when a directive needs data the dialect lacks or
    /// is unknown (the answer is then a miss).
    fn stat_format(&self, cmd: &str, fmt: &str, file: &str, m: &FileMeta) -> Option<String> {
        let mut out = String::new();
        let mut chars = fmt.chars();
        let unit = self.opt_u64(cmd, "block_unit").unwrap_or(512).max(1);
        while let Some(c) = chars.next() {
            if c != '%' {
                out.push(c);
                continue;
            }
            let Some(d) = chars.next() else {
                out.push('%');
                break;
            };
            match d {
                '%' => out.push('%'),
                'n' => out.push_str(file),
                'N' => {
                    let mut x = x1("file", file.to_owned());
                    x.insert("target", Value::from(m.target.clone()));
                    out.push_str(&self.text(cmd, "quoted_name", x)?);
                }
                's' => out.push_str(&m.size.to_string()),
                'b' => out.push_str(&(m.blocks.saturating_mul(1024) / unit).to_string()),
                'B' => out.push_str(&unit.to_string()),
                'o' => out.push_str(&self.opt_u64(cmd, "io_block")?.to_string()),
                'd' => out.push_str(&self.opt_u64(cmd, "device")?.to_string()),
                'D' => out.push_str(&format!("{:x}", self.opt_u64(cmd, "device")?)),
                'f' => out.push_str(&format!(
                    "{:x}",
                    Self::stat_type_bits(m) | (m.mode & 0o7777)
                )),
                'F' => out.push_str(&self.stat_kind(cmd, m)?),
                'a' => out.push_str(&format!("{:o}", m.mode & 0o7777)),
                'A' => out.push_str(&ls::mode_string(m)),
                'h' => out.push_str(&m.nlink.to_string()),
                'i' => out.push_str(&m.inode.to_string()),
                'u' => out.push_str(&m.uid.to_string()),
                'U' => out.push_str(&self.user_name(m.uid, false)),
                'g' => out.push_str(&m.gid.to_string()),
                'G' => out.push_str(&self.group_name(m.gid, false)),
                't' => out.push_str(&format!("{:x}", m.rdev.map_or(0, |r| r.0))),
                'T' => out.push_str(&format!("{:x}", m.rdev.map_or(0, |r| r.1))),
                'x' | 'y' | 'z' => out.push_str(&self.stat_time(cmd, m.mtime)?),
                'X' | 'Y' | 'Z' => out.push_str(&m.mtime.to_string()),
                'w' => out.push_str(&self.text(cmd, "no_birth", BTreeMap::new())?),
                'W' => out.push('0'),
                _ => return None,
            }
            if out.len() > self.ctx.limits.max_file_bytes {
                return None;
            }
        }
        Some(out)
    }

    // ---------------------------------------------------------------------------------------
    // Downloads
    // ---------------------------------------------------------------------------------------

    async fn fetch(
        &mut self,
        tool: &str,
        argv: &[String],
        url: &str,
        method: &str,
    ) -> FetchOutcome {
        self.fetch_with(tool, argv, url, method, None).await
    }

    /// The bytes of a request body; `Err` names the unreadable file.
    fn request_body(
        &mut self,
        parts: &[net::BodyPart],
        join: bool,
        stdin: &Option<Vec<u8>>,
    ) -> Result<Option<Vec<u8>>, (FsError, String)> {
        if parts.is_empty() {
            return Ok(None);
        }
        let max = self.ctx.limits.max_fetch_bytes;
        let mut body = Vec::new();
        for (i, p) in parts.iter().enumerate() {
            if join && i > 0 {
                body.push(b'&');
            }
            match p {
                net::BodyPart::Inline(s) => body.extend_from_slice(s.as_bytes()),
                net::BodyPart::File(f) if f == "-" => {
                    body.extend_from_slice(stdin.as_deref().unwrap_or_default());
                }
                net::BodyPart::File(f) => match self.read_file(f) {
                    Ok(d) => body.extend_from_slice(&d),
                    Err(e) => return Err((e, f.clone())),
                },
            }
            if body.len() > max {
                body.truncate(max);
                break;
            }
        }
        Ok(Some(body))
    }

    async fn fetch_with(
        &mut self,
        tool: &str,
        argv: &[String],
        url: &str,
        method: &str,
        body: Option<Vec<u8>>,
    ) -> FetchOutcome {
        let req = FetchRequest {
            decoy_id: self.ctx.conn.decoy_id.clone(),
            session_id: self.ctx.conn.session_id.clone(),
            tool: tool.to_owned(),
            argv: argv.to_vec(),
            url: url.to_owned(),
            method: method.to_owned(),
            cwd: self.cwd.to_string(),
            body,
        };
        let mut r = self.ctx.hooks.fetch.fetch(&req).await;
        if let FetchOutcome::Fetched { body, .. } = &mut r {
            body.truncate(self.ctx.limits.max_fetch_bytes);
        }
        r
    }

    #[allow(clippy::too_many_arguments)]
    fn report_download(
        &self,
        tool: &str,
        argv: &[String],
        url: &str,
        outcome: &str,
        status: Option<u16>,
        body: Option<&[u8]>,
        saved_as: Option<String>,
    ) {
        self.ctx.emit(ShellEvent::DownloadAttempt {
            tool: tool.to_owned(),
            argv: argv.to_vec(),
            url: url.to_owned(),
            outcome: outcome.to_owned(),
            status,
            bytes: body.map(|b| b.len() as u64),
            sha256: body.map(|b| hex::encode(Sha256::digest(b))),
            saved_as,
        });
    }

    fn fetch_context(url: &net::Url, r: &FetchOutcome) -> BTreeMap<&'static str, Value> {
        let mut x = BTreeMap::new();
        x.insert("url", Value::from(url.full.clone()));
        x.insert("scheme", Value::from(url.scheme.clone()));
        x.insert("host", Value::from(url.host.clone()));
        x.insert("port", Value::from(url.port));
        x.insert("path", Value::from(url.path.clone()));
        x.insert("outcome", Value::from(r.name()));
        match r {
            FetchOutcome::Fetched {
                status,
                content_type,
                body,
            } => {
                x.insert("status", Value::from(*status));
                x.insert("content_type", Value::from(content_type.clone()));
                x.insert("size", Value::from(body.len()));
            }
            FetchOutcome::HttpError { status, reason } => {
                x.insert("status", Value::from(*status));
                x.insert("reason", Value::from(reason.clone()));
            }
            _ => {}
        }
        x
    }

    /// Picks the file name `wget` saves to, per the dialect's `wget.existing` policy.
    fn wget_target(&self, name: &str, base: String) -> Result<String, ()> {
        let policy = self
            .d
            .option(name, "existing")
            .and_then(Json::as_str)
            .unwrap_or("overwrite");
        let exists = |s: &str| self.path(s).is_ok_and(|p| self.fs.lstat(&p).is_ok());
        if !exists(&base) {
            return Ok(base);
        }
        match policy {
            "suffix" => {
                for i in 1..1000 {
                    let c = format!("{base}.{i}");
                    if !exists(&c) {
                        return Ok(c);
                    }
                }
                Err(())
            }
            "error" => Err(()),
            _ => Ok(base),
        }
    }

    async fn b_wget(&mut self, name: &str, argv: &[String], stdin: &Option<Vec<u8>>) -> Outcome {
        let a = match net::parse_wget(argv) {
            Ok(a) => a,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let body = match self.request_body(&a.body, false, stdin) {
            Ok(b) => b,
            Err((e, f)) => {
                self.fail_path(&mut o, name, e.key(), &f, 1);
                return o;
            }
        };
        if a.urls.is_empty() {
            self.fail(&mut o, name, "missing_url", BTreeMap::new(), 1);
            return o;
        }
        let show = !a.quiet;
        let mut first_write = true;
        let mut final_status = 0;
        for u in &a.urls {
            let Some(url) = net::parse_url(u, "http") else {
                self.report_download(name, argv, u, "bad_url", None, None, None);
                self.say(&mut o, name, "bad_url", x1("url", u.clone()), 1, show, true);
                final_status = o.status;
                continue;
            };
            let r = self
                .fetch_with(name, argv, &url.full, &a.method, body.clone())
                .await;
            let mut x = Self::fetch_context(&url, &r);
            match &r {
                FetchOutcome::Fetched { status, body, .. } if *status < 400 => {
                    let file = match &a.output {
                        Some(f) if f == "-" => {
                            o.stdout.extend_from_slice(body);
                            self.report_download(
                                name,
                                argv,
                                &url.full,
                                "fetched",
                                Some(*status),
                                Some(body),
                                None,
                            );
                            x.insert("file", Value::from("-"));
                            self.say(&mut o, name, "fetched", x, 0, show, true);
                            continue;
                        }
                        Some(f) => f.clone(),
                        None => {
                            let base = match url.file_name() {
                                Some(n) => n,
                                None => match self.text(name, "default_name", BTreeMap::new()) {
                                    Some(n) => n,
                                    None => {
                                        self.report_download(
                                            name,
                                            argv,
                                            &url.full,
                                            "fetched",
                                            Some(*status),
                                            Some(body),
                                            None,
                                        );
                                        o.missing = Some(MissReason::MissingText {
                                            key: format!("{name}.default_name"),
                                        });
                                        continue;
                                    }
                                },
                            };
                            let base = match &a.prefix {
                                Some(p) => format!("{}/{base}", p.trim_end_matches('/')),
                                None => base,
                            };
                            match self.wget_target(name, base.clone()) {
                                Ok(t) => t,
                                Err(()) => {
                                    self.report_download(
                                        name,
                                        argv,
                                        &url.full,
                                        "fetched",
                                        Some(*status),
                                        Some(body),
                                        None,
                                    );
                                    self.fail_path(&mut o, name, "file_exists", &base, 1);
                                    final_status = o.status;
                                    continue;
                                }
                            }
                        }
                    };
                    let append = a.output.is_some() && !first_write;
                    first_write = false;
                    match self.write_file(&file, body, append, WriteCause::Download) {
                        Ok(p) => {
                            self.report_download(
                                name,
                                argv,
                                &url.full,
                                "fetched",
                                Some(*status),
                                Some(body),
                                Some(p.to_string()),
                            );
                            x.insert("file", Value::from(file.clone()));
                            self.say(&mut o, name, "fetched", x, 0, show, true);
                        }
                        Err(e) => {
                            self.report_download(
                                name,
                                argv,
                                &url.full,
                                "fetched",
                                Some(*status),
                                Some(body),
                                None,
                            );
                            self.fail_path(&mut o, name, e.key(), &file, 1);
                        }
                    }
                }
                FetchOutcome::Fetched { status, .. } => {
                    self.report_download(
                        name,
                        argv,
                        &url.full,
                        "http_error",
                        Some(*status),
                        None,
                        None,
                    );
                    self.say(&mut o, name, "http_error", x, 8, show, true);
                }
                other => {
                    let status = match other {
                        FetchOutcome::HttpError { status, .. } => Some(*status),
                        _ => None,
                    };
                    self.report_download(name, argv, &url.full, other.name(), status, None, None);
                    self.say(&mut o, name, other.name(), x, 1, show, true);
                }
            }
            if o.status != 0 {
                final_status = o.status;
            }
        }
        o.status = final_status;
        o
    }

    async fn b_curl(
        &mut self,
        name: &str,
        argv: &[String],
        tty: bool,
        stdin: &Option<Vec<u8>>,
    ) -> Outcome {
        let a = match net::parse_curl(argv) {
            Ok(a) => a,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let body = match self.request_body(&a.body, !a.upload, stdin) {
            Ok(b) => b,
            Err((e, f)) => {
                let mut o = Outcome::default();
                self.fail_path(&mut o, name, e.key(), &f, 26);
                return o;
            }
        };
        let mut o = Outcome::default();
        if a.urls.is_empty() {
            self.fail(&mut o, name, "missing_url", BTreeMap::new(), 2);
            return o;
        }
        let show_err = !a.silent || a.show_error;
        let mut final_status = 0;
        for u in &a.urls {
            let Some(url) = net::parse_url(u, "http") else {
                self.report_download(name, argv, u, "bad_url", None, None, None);
                self.say(
                    &mut o,
                    name,
                    "bad_url",
                    x1("url", u.clone()),
                    3,
                    show_err,
                    true,
                );
                final_status = o.status;
                continue;
            };
            let r = self
                .fetch_with(name, argv, &url.full, &a.method, body.clone())
                .await;
            let mut x = Self::fetch_context(&url, &r);
            let http_status = match &r {
                FetchOutcome::Fetched { status, .. } | FetchOutcome::HttpError { status, .. } => {
                    Some(*status)
                }
                _ => None,
            };
            match &r {
                FetchOutcome::Fetched { status, .. } | FetchOutcome::HttpError { status, .. }
                    if a.fail && *status >= 400 =>
                {
                    self.report_download(
                        name,
                        argv,
                        &url.full,
                        "http_error",
                        Some(*status),
                        None,
                        None,
                    );
                    self.say(&mut o, name, "http_error", x, 22, show_err, true);
                }
                FetchOutcome::HttpError { .. } => {
                    self.report_download(
                        name,
                        argv,
                        &url.full,
                        "http_error",
                        http_status,
                        None,
                        None,
                    );
                    o.status = 0;
                }
                FetchOutcome::Fetched { status, body, .. } => {
                    let file = if let Some(f) = &a.output {
                        Some(f.clone())
                    } else if a.remote_name {
                        match url.file_name() {
                            Some(n) => Some(n),
                            None => {
                                self.report_download(
                                    name,
                                    argv,
                                    &url.full,
                                    "fetched",
                                    Some(*status),
                                    Some(body),
                                    None,
                                );
                                self.say(&mut o, name, "no_remote_name", x, 23, show_err, true);
                                final_status = o.status;
                                continue;
                            }
                        }
                    } else {
                        None
                    };
                    match file {
                        Some(f) if f != "-" => {
                            match self.write_file(&f, body, false, WriteCause::Download) {
                                Ok(p) => {
                                    self.report_download(
                                        name,
                                        argv,
                                        &url.full,
                                        "fetched",
                                        Some(*status),
                                        Some(body),
                                        Some(p.to_string()),
                                    );
                                    x.insert("file", Value::from(f));
                                    self.say(&mut o, name, "progress", x, 0, !a.silent, true);
                                }
                                Err(e) => {
                                    self.report_download(
                                        name,
                                        argv,
                                        &url.full,
                                        "fetched",
                                        Some(*status),
                                        Some(body),
                                        None,
                                    );
                                    self.fail_path(&mut o, name, e.key(), &f, 23);
                                }
                            }
                        }
                        _ => {
                            self.report_download(
                                name,
                                argv,
                                &url.full,
                                "fetched",
                                Some(*status),
                                Some(body),
                                None,
                            );
                            o.stdout.extend_from_slice(body);
                            self.say(&mut o, name, "progress", x, 0, !a.silent && !tty, true);
                        }
                    }
                }
                other => {
                    self.report_download(name, argv, &url.full, other.name(), None, None, None);
                    self.say(&mut o, name, other.name(), x, 7, show_err, true);
                }
            }
            if o.status != 0 {
                final_status = o.status;
            }
        }
        o.status = final_status;
        o
    }

    async fn b_tftp(&mut self, name: &str, argv: &[String]) -> Outcome {
        let a = match net::parse_tftp(argv) {
            Ok(a) => a,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let port = a.port.map(|p| format!(":{p}")).unwrap_or_default();
        let full = format!(
            "tftp://{}{port}/{}",
            a.host,
            a.remote.trim_start_matches('/')
        );
        let url = net::Url {
            scheme: "tftp".into(),
            host: a.host.clone(),
            port: a.port,
            path: format!("/{}", a.remote.trim_start_matches('/')),
            full: full.clone(),
        };
        if !a.get {
            // Upload: the hook sees the request and the content sent.
            let data = match self.read_file(&a.local) {
                Ok(d) => d,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), &a.local, 1);
                    return o;
                }
            };
            let mut data = data;
            data.truncate(self.ctx.limits.max_fetch_bytes);
            let r = self.fetch_with(name, argv, &full, "put", Some(data)).await;
            self.report_download(name, argv, &full, r.name(), None, None, None);
            let x = Self::fetch_context(&url, &r);
            self.say(&mut o, name, &format!("put_{}", r.name()), x, 1, true, true);
            return o;
        }
        let r = self.fetch(name, argv, &full, "get").await;
        let mut x = Self::fetch_context(&url, &r);
        match &r {
            FetchOutcome::Fetched { body, .. } => {
                match self.write_file(&a.local, body, false, WriteCause::Download) {
                    Ok(p) => {
                        self.report_download(
                            name,
                            argv,
                            &full,
                            "fetched",
                            None,
                            Some(body),
                            Some(p.to_string()),
                        );
                        x.insert("file", Value::from(a.local.clone()));
                        self.say(&mut o, name, "fetched", x, 0, true, true);
                    }
                    Err(e) => {
                        self.report_download(name, argv, &full, "fetched", None, Some(body), None);
                        self.fail_path(&mut o, name, e.key(), &a.local, 1);
                    }
                }
            }
            other => {
                self.report_download(name, argv, &full, other.name(), None, None, None);
                self.say(&mut o, name, other.name(), x, 1, true, true);
            }
        }
        o
    }

    async fn b_ftpget(&mut self, name: &str, argv: &[String]) -> Outcome {
        let args = argv.get(1..).unwrap_or_default();
        let opts = match parse_opts(args, "cvupP", "upP", &[]) {
            Ok(o) => o,
            Err(opt) => return self.bad_option(name, &opt),
        };
        let mut o = Outcome::default();
        let (host, local, remote) = match opts.operands.as_slice() {
            [h, r] => (
                h.clone(),
                r.rsplit('/').next().unwrap_or(r).to_owned(),
                r.clone(),
            ),
            [h, l, r] => (h.clone(), l.clone(), r.clone()),
            _ => {
                self.fail(&mut o, name, "usage", BTreeMap::new(), 1);
                return o;
            }
        };
        let port: Option<u16> = opts.value('P').and_then(|p| p.parse().ok());
        let user = opts.value('u').map(|u| format!("{u}@")).unwrap_or_default();
        let port_s = port.map(|p| format!(":{p}")).unwrap_or_default();
        let path = format!("/{}", remote.trim_start_matches('/'));
        let full = format!("ftp://{user}{host}{port_s}{path}");
        let url = net::Url {
            scheme: "ftp".into(),
            host,
            port,
            path,
            full: full.clone(),
        };
        let r = self.fetch(name, argv, &full, "GET").await;
        let mut x = Self::fetch_context(&url, &r);
        match &r {
            FetchOutcome::Fetched { body, .. } => {
                match self.write_file(&local, body, false, WriteCause::Download) {
                    Ok(p) => {
                        self.report_download(
                            name,
                            argv,
                            &full,
                            "fetched",
                            None,
                            Some(body),
                            Some(p.to_string()),
                        );
                        x.insert("file", Value::from(local.clone()));
                        self.say(&mut o, name, "fetched", x, 0, opts.has('v'), true);
                    }
                    Err(e) => {
                        self.report_download(name, argv, &full, "fetched", None, Some(body), None);
                        self.fail_path(&mut o, name, e.key(), &local, 1);
                    }
                }
            }
            other => {
                self.report_download(name, argv, &full, other.name(), None, None, None);
                self.say(&mut o, name, other.name(), x, 1, true, true);
            }
        }
        o
    }

    // ---------------------------------------------------------------------------------------
    // Interpreters
    // ---------------------------------------------------------------------------------------

    async fn b_sh(
        &mut self,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let args: Vec<String> = argv.iter().skip(1).map(|a| lossy(a)).collect();
        let mut i = 0;
        while let Some(a) = args.get(i) {
            match a.as_str() {
                "-c" => {
                    let Some(src) = argv.get(i + 2) else {
                        let mut o = Outcome::default();
                        self.fail(&mut o, name, "c_requires_arg", BTreeMap::new(), 2);
                        return o;
                    };
                    let src = src.clone();
                    let pos = args.get(i + 2..).unwrap_or_default().to_vec();
                    return self.interpret(&src, pos, out, io, false).await;
                }
                "-" | "-s" => break,
                s if s.starts_with('-')
                    && s.len() > 1
                    && s.chars().skip(1).all(|c| "eixvlu".contains(c)) =>
                {
                    i += 1
                }
                s if s.starts_with('-') => return self.bad_option(name, s),
                file => {
                    let file = file.to_owned();
                    let rest = argv.get(i + 1..).unwrap_or_default().to_vec();
                    return self.exec_file(&file, rest, out, io, Some(name)).await;
                }
            }
        }
        match stdin {
            Some(src) => {
                self.ctx.emit(ShellEvent::ExecutionAttempt {
                    path: "-".into(),
                    argv: argv.iter().map(|a| lossy(a)).collect(),
                    sha256: Some(hex::encode(Sha256::digest(&src))),
                    kind: "script".into(),
                    detail: Some(name.to_owned()),
                    outcome: "interpreted".into(),
                });
                self.interpret(&src, Vec::new(), out, io, false).await
            }
            // An interactive child shell: the session simply continues.
            None => Outcome::default(),
        }
    }

    async fn b_source(
        &mut self,
        name: &str,
        args: &[String],
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut o = Outcome::default();
        let Some(file) = args.first() else {
            self.fail(&mut o, name, "usage", BTreeMap::new(), 2);
            return o;
        };
        match self.read_file(file) {
            Ok(src) => {
                self.ctx.emit(ShellEvent::ExecutionAttempt {
                    path: file.clone(),
                    argv: args.to_vec(),
                    sha256: Some(hex::encode(Sha256::digest(&src))),
                    kind: "script".into(),
                    detail: Some(name.to_owned()),
                    outcome: "interpreted".into(),
                });
                let pos = args.get(1..).unwrap_or_default().to_vec();
                self.interpret(&src, pos, out, io, true).await
            }
            Err(e) => {
                self.fail_path(&mut o, name, e.key(), file, 1);
                o
            }
        }
    }

    async fn b_busybox(
        &mut self,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut o = Outcome::default();
        let Some(applet) = argv.get(1).map(|a| lossy(a)) else {
            self.say(&mut o, name, "usage", BTreeMap::new(), 0, true, false);
            return o;
        };
        let applets: Option<Vec<String>> = self
            .d
            .option(name, "applets")
            .and_then(Json::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            });
        let known = match &applets {
            Some(list) => list.contains(&applet),
            None => self.d.dialect.commands.contains_key(&applet),
        };
        if !known {
            self.fail(&mut o, name, "applet_not_found", x1("applet", applet), 127);
            return o;
        }
        if !self.d.dialect.commands.contains_key(&applet) {
            o.missing = Some(MissReason::NotCaptured);
            return o;
        }
        let rest = argv.get(1..).unwrap_or_default().to_vec();
        self.dispatch(rest, stdin, tty, out, io).await
    }

    async fn b_nohup(
        &mut self,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let rest = argv.get(1..).unwrap_or_default().to_vec();
        if rest.is_empty() {
            let mut o = Outcome::default();
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 125);
            return o;
        }
        let mut o = self.dispatch(rest, stdin, false, out, io).await;
        if tty {
            let data = std::mem::take(&mut o.stdout);
            match self
                .d
                .option(name, "file")
                .and_then(Json::as_str)
                .map(str::to_owned)
            {
                Some(f) => {
                    let _ = self.write_file(&f, &data, true, WriteCause::Redirect);
                }
                None => {
                    o.missing = Some(MissReason::MissingText {
                        key: format!("{name}.file"),
                    });
                }
            }
            let status = o.status;
            self.say(&mut o, name, "notice", BTreeMap::new(), status, true, true);
            o.status = status;
        }
        o
    }
}

/// `grep` over one input (wrapper keeping the call site short).
fn grep_one(
    data: &[u8],
    re: &regex::bytes::Regex,
    o: text::GrepOpts,
    prefix: Option<&[u8]>,
) -> (Vec<u8>, u64) {
    text::grep(data, re, o, prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn options() {
        let o =
            parse_opts(&s(&["-la", "x", "-n5", "--", "-y"]), "lan", "n", &[]).unwrap_or_default();
        assert!(o.has('l') && o.has('a'));
        assert_eq!(o.value('n'), Some("5"));
        assert_eq!(o.operands, s(&["x", "-y"]));
        assert_eq!(parse_opts(&s(&["-z"]), "l", "", &[]), Err("-z".into()));
        let o =
            parse_opts(&s(&["--lines=3", "-"]), "n", "n", &[("lines", 'n')]).unwrap_or_default();
        assert_eq!(o.value('n'), Some("3"));
        assert_eq!(o.operands, s(&["-"]));
        assert!(parse_opts(&s(&["-n"]), "n", "n", &[]).is_err());
    }

    #[test]
    fn modes() {
        assert_eq!(apply_mode("755", 0, 0o022, false), Some(0o755));
        assert_eq!(apply_mode("+x", 0o644, 0o022, false), Some(0o755));
        assert_eq!(apply_mode("u+x", 0o644, 0o022, false), Some(0o744));
        assert_eq!(apply_mode("go-rwx", 0o755, 0o022, false), Some(0o700));
        assert_eq!(apply_mode("a=r", 0o755, 0o022, false), Some(0o444));
        assert_eq!(apply_mode("u=rwx,g=rx,o=", 0, 0o022, false), Some(0o750));
        assert_eq!(apply_mode("q", 0o644, 0, false), None);
        assert_eq!(apply_mode("99999", 0o644, 0, false), None);
    }
}
