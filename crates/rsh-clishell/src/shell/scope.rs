//! The state of a shell and what acts on it: assignments, subshell snapshots, traps and
//! signals, job control, `declare`, `exec` redirections and process substitution.
//!
//! Signals only ever reach the emulated shell and its own job table: `kill` never touches a
//! process of the host.

use rsh_base::BoxFuture;
use std::collections::BTreeMap;
use std::sync::Arc;

use indexmap::IndexMap;
use minijinja::value::Value;
use serde_json::Value as Json;

use super::engine::{Dest, Flow, Outcome, Routing, ShellEngine, ShellOpts};
use super::expand::list_cost;
use super::fds::{Fd, Fds};
use super::fs::VPath;
use super::octets;
use super::syntax::{self, Assign, AssignValue, ParseLimits, SimpleCmd, valid_name};
use super::vars::{Key, Saved, VarError, Vars};
use crate::engine::{Interaction, Response, Stream};
use crate::event::{MissReason, ShellEvent};

/// Process substitutions open at once.
const MAX_PROC_SUBS: usize = 16;

/// Signal names by number (Linux, the numbers `kill -N` and `trap N` use).
const SIGNALS: &[&str] = &[
    "EXIT", "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1", "SEGV",
    "USR2", "PIPE", "ALRM", "TERM", "STKFLT", "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU",
    "URG", "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "IO", "PWR", "SYS",
];

/// What a subshell may change and its parent keeps.
pub(super) struct Scope {
    vars: Vars,
    cwd: VPath,
    logout: bool,
    funcs: IndexMap<String, Arc<SimpleCmd>>,
    positional: Vec<String>,
    opts: ShellOpts,
    traps: IndexMap<String, String>,
    redirect: Option<Routing>,
    fds: Fds,
    arg0: Option<String>,
    umask: u32,
    aliases: Arc<IndexMap<String, String>>,
    ulimits: BTreeMap<char, String>,
    shopts: BTreeMap<String, bool>,
    dir_stack: Vec<VPath>,
    hashed: IndexMap<String, (String, u32)>,
    subshell_level: u32,
}

/// A process substitution the current command can open.
#[derive(Clone, Debug)]
pub(super) struct ProcSub {
    pub path: String,
    /// What the command reads (`<(…)`) or has written so far (`>(…)`).
    pub data: Vec<u8>,
    /// The command of `>(…)`, run when the writer is done.
    pub sink: Option<Vec<u8>>,
}

fn x1(k: &'static str, v: impl Into<Value>) -> BTreeMap<&'static str, Value> {
    let mut m = BTreeMap::new();
    m.insert(k, v.into());
    m
}

/// The value holding the bytes an expansion or a command line gave.
fn value_of(b: &[u8]) -> String {
    octets::decode(b)
}

/// A signal given as a number or a name, with or without `SIG`.
fn signal(spec: &str) -> Option<(usize, &'static str)> {
    if let Ok(n) = spec.parse::<usize>() {
        return SIGNALS.get(n).map(|s| (n, *s));
    }
    let upper = spec.to_ascii_uppercase();
    let name = upper.strip_prefix("SIG").unwrap_or(&upper);
    SIGNALS
        .iter()
        .position(|s| *s == name)
        .and_then(|n| SIGNALS.get(n).map(|s| (n, *s)))
}

impl ShellEngine {
    // -----------------------------------------------------------------------------------
    // Variables
    // -----------------------------------------------------------------------------------

    pub(super) fn variable_anomaly(&self, name: &str, e: VarError) {
        let kind = match e {
            VarError::TooMany => "variable_limit",
            VarError::Memory => "variable_memory",
            VarError::Subscript | VarError::ReadOnly => return,
        };
        self.ctx.emit(ShellEvent::Anomaly {
            kind: kind.into(),
            detail: name.to_owned(),
        });
    }

    /// Reports what a read-only mark refused, as the command `cmd` (`None`: an assignment
    /// statement) and returns the status that gives. The dialect says whether the shell
    /// then ends (`readonly_exits`); a refused statement ends its line in any case.
    pub(super) async fn refused(&mut self, cmd: Option<&str>, out: &mut Response) -> Option<i32> {
        let name = self.vars.take_refused()?;
        let shell = self.d.dialect.shell_name.clone();
        let command = cmd.unwrap_or(&shell);
        let mut o = Outcome::default();
        self.fail(&mut o, command, "readonly_variable", x1("name", name), 1);
        if let Some(reason) = o.missing.take() {
            let words = String::from_utf8_lossy(&self.line)
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            self.resolve_miss(&mut o, reason, words, None).await;
        }
        self.emit_err(out, &o.stderr);
        self.status = o.status;
        let top = self.interactive && self.depth == 0;
        let exits = self
            .d
            .option(command, "readonly_exits")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        if exits && !top {
            self.logout = true;
        } else if cmd.is_none() {
            self.abandoned = true;
        }
        Some(o.status)
    }

    /// Sets a shell variable within the session's variable limits.
    pub(super) fn set_var(&mut self, name: String, value: String) {
        if let Err(e) = self.vars.set(&name, &value, &self.ctx.limits) {
            self.variable_anomaly(&name, e);
        }
    }

    /// Sets an array element within the limits.
    pub(super) fn set_element(&mut self, name: &str, key: &Key, value: &str) {
        if let Err(e) = self.vars.set_element(name, key, value, &self.ctx.limits) {
            self.variable_anomaly(name, e);
        }
    }

    /// Carries out one assignment of `name=value …` or `name=(…)`.
    pub(super) fn assign<'a>(
        &'a mut self,
        a: &'a Assign,
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            match &a.value {
                AssignValue::Word(w) => {
                    let value = value_of(&self.expand_flat(w, out, io).await);
                    // A value cut short by a spent budget is not assigned at all.
                    if self.expand_failed || self.exhausted() {
                        return;
                    }
                    match &a.index {
                        Some(sub) => {
                            let Some(key) = self.subscript_key(&a.name, sub, out, io).await else {
                                return;
                            };
                            let value = match self.vars.element(&a.name, &key) {
                                Some(old) if a.append => {
                                    if !self.ctx.meter.build(old.len() + value.len()) {
                                        return;
                                    }
                                    format!("{old}{value}")
                                }
                                _ => value,
                            };
                            self.set_element(&a.name, &key, &value);
                        }
                        None => {
                            let value = match self.vars.get(&a.name) {
                                Some(old) if a.append => {
                                    if !self.ctx.meter.build(old.len() + value.len()) {
                                        return;
                                    }
                                    format!("{old}{value}")
                                }
                                _ => value,
                            };
                            self.set_var(a.name.clone(), value);
                        }
                    }
                }
                AssignValue::Array(items) => {
                    let assoc = self.vars.is_assoc(&a.name);
                    // Everything is expanded before the array changes: `a=("${a[@]}" x)`.
                    let mut values: Vec<(Option<Key>, String)> = Vec::new();
                    for item in items {
                        if values.len() > self.ctx.limits.max_array_elements {
                            break;
                        }
                        match &item.index {
                            Some(sub) => {
                                let Some(key) = self.subscript_key(&a.name, sub, out, io).await
                                else {
                                    return;
                                };
                                let v = value_of(&self.expand_flat(&item.value, out, io).await);
                                values.push((Some(key), v));
                            }
                            None => {
                                let words = std::slice::from_ref(&item.value);
                                for v in self.expand_words(words, out, io).await {
                                    values.push((None, value_of(&v)));
                                }
                            }
                        }
                        if self.expand_failed || self.exhausted() {
                            return;
                        }
                    }
                    let mut next = if a.append {
                        self.vars.end_index(&a.name)
                    } else {
                        if let Err(e) = self.vars.clear_array(&a.name, assoc, &self.ctx.limits) {
                            self.variable_anomaly(&a.name, e);
                            return;
                        }
                        0
                    };
                    if a.append {
                        let _ = self.vars.declare(&a.name, Some(assoc), &self.ctx.limits);
                    }
                    for (key, v) in values {
                        let key = match key {
                            Some(k) => k,
                            None if assoc => continue,
                            None => Key::Index(next),
                        };
                        if let Key::Index(i) = key {
                            next = i.saturating_add(1);
                        }
                        if let Err(e) = self.vars.set_element(&a.name, &key, &v, &self.ctx.limits) {
                            self.variable_anomaly(&a.name, e);
                            break;
                        }
                    }
                }
            }
        })
    }

    /// The assignments of `name=value command`: made and exported for the command only.
    pub(super) fn assign_temporary<'a>(
        &'a mut self,
        assigns: &'a [&'a Assign],
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Vec<(String, Saved)>> {
        Box::pin(async move {
            let mut saved = Vec::new();
            for a in assigns {
                saved.push((a.name.clone(), self.vars.save(&a.name)));
                self.assign(a, out, io).await;
                self.vars.set_exported(&a.name, true);
            }
            saved
        })
    }

    pub(super) fn restore_variables(&mut self, saved: Vec<(String, Saved)>) {
        for (name, old) in saved.into_iter().rev() {
            self.vars.restore(&name, old);
        }
    }

    /// Makes `name` local to the running function.
    fn make_local(&mut self, name: &str) {
        let old = self.vars.save(name);
        if let Some(frame) = self.locals.last_mut()
            && !frame.iter().any(|(k, _)| k == name)
        {
            frame.push((name.to_owned(), old));
        }
    }

    /// `declare`, `typeset` and `local`.
    pub(super) fn b_declare(&mut self, name: &str, args: &[String], local: bool) -> Outcome {
        let mut o = Outcome::default();
        if local && self.locals.is_empty() {
            self.fail(&mut o, name, "not_in_function", BTreeMap::new(), 1);
            return o;
        }
        let mut array = None;
        let mut export = None;
        let mut readonly = false;
        let mut global = false;
        let mut names = Vec::new();
        for a in args {
            let flag = match a.as_bytes().first() {
                Some(b'-') => Some(true),
                Some(b'+') => Some(false),
                _ => None,
            };
            let Some(on) = flag.filter(|_| a.len() > 1 && a != "--") else {
                if a != "--" {
                    names.push(a.clone());
                }
                continue;
            };
            for c in a.chars().skip(1) {
                match c {
                    'a' if self.d.dialect.grammar.arrays => array = Some(false),
                    'A' if self.d.dialect.grammar.arrays => array = Some(true),
                    'x' => export = Some(on),
                    'r' => readonly |= on,
                    'g' => global = true,
                    // The integer attribute only changes how later values are read.
                    'i' => {}
                    other => {
                        let mut bad =
                            x1("option", format!("{}{other}", if on { '-' } else { '+' }));
                        bad.insert("cmd", Value::from(name.to_owned()));
                        self.fail(&mut o, name, "invalid_option", bad, 2);
                        o.missing = Some(MissReason::UnsupportedArguments);
                        return o;
                    }
                }
            }
        }
        if names.is_empty() {
            o.missing = Some(MissReason::UnsupportedArguments);
            return o;
        }
        let inherit = self
            .d
            .option("local", "inherit")
            .and_then(Json::as_bool)
            .unwrap_or(true);
        for a in names {
            let (n, v) = match a.split_once('=') {
                Some((n, v)) => (n.to_owned(), Some(v.to_owned())),
                None => (a.clone(), None),
            };
            if !valid_name(n.as_bytes()) {
                self.fail(&mut o, name, "invalid_identifier", x1("name", a), 1);
                continue;
            }
            if local || (self.func_depth > 0 && !global) {
                let fresh = self
                    .locals
                    .last()
                    .is_some_and(|f| !f.iter().any(|(k, _)| *k == n));
                self.make_local(&n);
                // A new local array starts empty; so does a scalar where the shell does
                // not let a local inherit the outer value.
                if fresh && (array.is_some() || (!inherit && v.is_none())) {
                    self.vars.unset(&n);
                }
            }
            if let Err(e) = self.vars.declare(&n, array, &self.ctx.limits) {
                self.variable_anomaly(&n, e);
                continue;
            }
            match v {
                Some(v) => self.set_var(n.clone(), v),
                None if local && inherit && array.is_none() && self.vars.get(&n).is_none() => {
                    self.set_var(n.clone(), String::new());
                }
                None => {}
            }
            if let Some(on) = export {
                self.vars.set_exported(&n, on);
            }
            if readonly {
                self.vars.set_readonly(&n);
            }
        }
        o
    }

    /// `readonly [-p] [-a|-A] name[=value]…`.
    pub(super) fn b_readonly(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let mut array = None;
        let mut names = Vec::new();
        for a in args {
            match a.as_str() {
                "-p" | "--" => {}
                "-a" if self.d.dialect.grammar.arrays => array = Some(false),
                "-A" if self.d.dialect.grammar.arrays => array = Some(true),
                flag if flag.starts_with('-') && flag.len() > 1 => {
                    let mut bad = x1("option", flag.to_owned());
                    bad.insert("cmd", Value::from(name.to_owned()));
                    self.fail(&mut o, name, "invalid_option", bad, 2);
                    o.missing = Some(MissReason::UnsupportedArguments);
                    return o;
                }
                _ => names.push(a),
            }
        }
        if names.is_empty() {
            let mut marked: Vec<(String, Option<String>)> = self
                .vars
                .readonly_names()
                .map(|n| (n.to_owned(), self.vars.get(n).map(str::to_owned)))
                .collect();
            marked.sort();
            for (n, v) in marked {
                let set = v.is_some();
                let mut x = x1("name", n);
                x.insert("value", Value::from(v.unwrap_or_default()));
                x.insert("set", Value::from(set));
                self.say(&mut o, name, "line", x, 0, true, false);
            }
            return o;
        }
        for a in names {
            let (n, v) = match a.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (a.as_str(), None),
            };
            if !valid_name(n.as_bytes()) {
                self.fail(&mut o, name, "invalid_identifier", x1("name", a.clone()), 1);
                continue;
            }
            if let Err(e) = self.vars.declare(n, array, &self.ctx.limits) {
                self.variable_anomaly(n, e);
                continue;
            }
            if let Some(v) = v {
                self.set_var(n.to_owned(), v.to_owned());
            }
            self.vars.set_readonly(n);
        }
        o
    }

    /// `unset [-v|-f] name… 'name[sub]'…`.
    pub(super) async fn b_unset(&mut self, args: &[String], out: &mut Response) -> Outcome {
        let mut functions = false;
        let mut variables = false;
        for a in args {
            match a.as_str() {
                "-f" => functions = true,
                "-v" => variables = true,
                "--" => {}
                _ => {
                    if let Some((name, sub)) = a
                        .strip_suffix(']')
                        .and_then(|a| a.split_once('['))
                        .filter(|(n, _)| self.d.dialect.grammar.arrays && valid_name(n.as_bytes()))
                    {
                        if sub == "@" || sub == "*" {
                            self.vars.unset(name);
                            continue;
                        }
                        let key = if self.vars.is_assoc(name) {
                            Some(Key::Name(sub.to_owned()))
                        } else {
                            let n = self.arith_eval(sub, out).await;
                            self.expand_failed = false;
                            n.and_then(|n| self.element_key(name, &n.to_string()))
                        };
                        if let Some(k) = key {
                            self.vars.unset_element(name, &k);
                        }
                    } else if functions {
                        self.funcs.shift_remove(a);
                    } else {
                        // Without `-v`, a name that is no variable names a function.
                        if !variables && self.vars.get(a).is_none() && !self.vars.is_array(a) {
                            self.funcs.shift_remove(a);
                        }
                        self.vars.unset(a);
                    }
                }
            }
        }
        Outcome::default()
    }

    // -----------------------------------------------------------------------------------
    // Standard streams of the shell
    // -----------------------------------------------------------------------------------

    /// Writes to the shell's standard output: the response, or where `exec >…` sent it.
    pub(super) fn emit_out(&mut self, out: &mut Response, bytes: &[u8]) {
        let dest = self.redirect.as_ref().map_or(Dest::Stdout, |r| r.d1);
        self.emit_to(out, dest, bytes);
    }

    /// Writes to the shell's standard error.
    pub(super) fn emit_err(&mut self, out: &mut Response, bytes: &[u8]) {
        let dest = self.redirect.as_ref().map_or(Dest::Stderr, |r| r.d2);
        self.emit_to(out, dest, bytes);
    }

    fn emit_to(&mut self, out: &mut Response, dest: Dest, bytes: &[u8]) {
        if self.exhausted() {
            return;
        }
        self.flush_escaped(out);
        let max = self.output_bound();
        match dest {
            Dest::Stdout => {
                out.push(Stream::Stdout, bytes, 0, max);
            }
            Dest::Stderr => {
                out.push(Stream::Stderr, bytes, 0, max);
            }
            Dest::Direct(s) => self.emit_direct(out, s, bytes),
            Dest::Null => {}
            Dest::File(i) => {
                let path = self
                    .redirect
                    .as_ref()
                    .and_then(|r| r.files.get(i))
                    .map(|(p, _)| p.clone());
                if let Some(path) = path
                    && !bytes.is_empty()
                {
                    let _ = self.write_redirected(&path, bytes);
                }
            }
        }
    }

    /// `exec` with redirections only: they stay for the rest of the shell.
    pub(super) fn redirect_shell(&mut self, r: Routing) {
        let old = self.redirect.take();
        let (old_d1, old_d2, mut files) = match old {
            Some(o) => (o.d1, o.d2, o.files),
            None => (Dest::Stdout, Dest::Stderr, Vec::new()),
        };
        let base = files.len();
        // The paths are fixed now: a later `cd` does not move them.
        for (path, append) in r.files.iter().take(16usize.saturating_sub(base)) {
            let path = self
                .path(path)
                .map_or_else(|_| path.clone(), |p| p.to_string());
            files.push((path, *append));
        }
        let limit = files.len();
        let map = |d: Dest| match d {
            Dest::Stdout => old_d1,
            Dest::Stderr => old_d2,
            Dest::Direct(s) => Dest::Direct(s),
            Dest::File(i) if base + i < limit => Dest::File(base + i),
            Dest::File(_) | Dest::Null => Dest::Null,
        };
        // A duplicate kept by `exec` is the stream as it is now, whatever the shell's own
        // is sent to later.
        for (n, fd) in r.fds {
            let fd = fd.map(|fd| match fd {
                Fd::Stream(d @ (Dest::Stdout | Dest::Stderr)) => {
                    let (now, plain) = if d == Dest::Stdout {
                        (old_d1, Stream::Stdout)
                    } else {
                        (old_d2, Stream::Stderr)
                    };
                    match now {
                        Dest::Stdout => Fd::Stream(Dest::Direct(Stream::Stdout)),
                        Dest::Stderr => Fd::Stream(Dest::Direct(Stream::Stderr)),
                        Dest::File(i) => files
                            .get(i)
                            .map_or(Fd::Stream(Dest::Direct(plain)), |(path, _)| {
                                Fd::File(path.clone())
                            }),
                        other => Fd::Stream(other),
                    }
                }
                other => other,
            });
            match fd {
                Some(fd) => self.fds.insert(n, fd),
                None => self.fds.remove(&n),
            };
        }
        if let Some(n) = r.stdin_fd
            && self.stdin_stack.len() < 16
        {
            self.push_fd_input(n);
        }
        self.redirect = Some(Routing {
            d1: map(r.d1),
            d2: map(r.d2),
            files,
            stdin: None,
            fds: Vec::new(),
            stdin_fd: None,
        });
    }

    // -----------------------------------------------------------------------------------
    // Subshells
    // -----------------------------------------------------------------------------------

    /// Starts a subshell: it inherits everything, but traps with commands are reset.
    pub(super) fn enter_subshell(&mut self) -> Scope {
        // The snapshot is copied as soon as the subshell changes something.
        let held = self
            .vars
            .memory()
            .saturating_add(list_cost(&self.positional));
        self.ctx.meter.work(64 + held as u64 / 16);
        let scope = Scope {
            vars: self.vars.clone(),
            cwd: self.cwd.clone(),
            logout: self.logout,
            funcs: self.funcs.clone(),
            positional: self.positional.clone(),
            opts: self.opts,
            traps: self.traps.clone(),
            redirect: self.redirect.clone(),
            fds: self.fds.clone(),
            arg0: self.arg0.clone(),
            umask: self.umask,
            aliases: Arc::clone(&self.aliases),
            ulimits: self.ulimits.clone(),
            shopts: self.shopts.clone(),
            dir_stack: self.dir_stack.clone(),
            hashed: self.hashed.clone(),
            subshell_level: self.subshell_level,
        };
        self.subshell_level = self.subshell_level.saturating_add(1);
        self.traps.retain(|_, command| command.is_empty());
        scope
    }

    /// Runs the subshell's own `EXIT` trap and returns to the parent's state.
    pub(super) async fn leave_subshell(
        &mut self,
        scope: Scope,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) {
        self.run_exit_trap(out, io).await;
        self.vars = scope.vars;
        self.fs.cwd = scope.cwd.clone();
        self.cwd = scope.cwd;
        // `kill $$` in a subshell still ends the shell.
        self.logout = scope.logout || self.killed.is_some();
        self.funcs = scope.funcs;
        self.positional = scope.positional;
        self.opts = scope.opts;
        self.traps = scope.traps;
        self.redirect = scope.redirect;
        self.fds = scope.fds;
        self.arg0 = scope.arg0;
        self.umask = scope.umask;
        self.aliases = scope.aliases;
        self.ulimits = scope.ulimits;
        self.shopts = scope.shopts;
        self.dir_stack = scope.dir_stack;
        self.hashed = scope.hashed;
        self.subshell_level = scope.subshell_level;
        self.flow = Flow::None;
        self.abandoned = false;
    }

    // -----------------------------------------------------------------------------------
    // Traps and signals
    // -----------------------------------------------------------------------------------

    /// Runs a trap's command in the current shell, keeping `$?` unless the command exits.
    pub(super) async fn run_trap(
        &mut self,
        command: &str,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) {
        if command.is_empty() || self.in_trap || self.depth >= self.ctx.limits.max_nesting {
            return;
        }
        let script = match syntax::parse_with(
            command.as_bytes(),
            ParseLimits {
                max_tokens: self.ctx.limits.max_tokens.saturating_mul(8),
                max_commands: self.ctx.limits.max_script_commands,
            },
            &self.parse_options(),
        ) {
            Ok(s) => s,
            Err(e) => {
                let o = self.parse_error(&e).await;
                self.emit_err(out, &o.stderr);
                return;
            }
        };
        let (status, logout, flow) = (self.status, self.logout, self.flow);
        self.logout = false;
        self.flow = Flow::None;
        self.in_trap = true;
        self.depth += 1;
        self.run_script(&script, out, io).await;
        self.depth -= 1;
        self.in_trap = false;
        if !self.logout {
            self.status = status;
            self.logout = logout;
        }
        self.flow = flow;
    }

    /// Runs the `EXIT` trap, once.
    pub(super) async fn run_exit_trap(&mut self, out: &mut Response, io: &mut dyn Interaction) {
        if let Some(command) = self.traps.shift_remove("EXIT") {
            // A shell that ran out of budget still cleans up, a little.
            self.budget = self.budget.max(16);
            self.run_trap(&command, out, io).await;
        }
    }

    /// Whether `trap` accepts `ERR` (bash).
    fn has_err_trap(&self) -> bool {
        self.d
            .option("trap", "err")
            .and_then(Json::as_bool)
            .unwrap_or(false)
    }

    /// `trap [-p] [action] [signal…]`.
    pub(super) fn b_trap(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let mut args = args;
        let mut list = false;
        while let Some(a) = args.first() {
            match a.as_str() {
                // dash and ash list traps with no option at all.
                "-p" if self
                    .d
                    .option(name, "print_flag")
                    .and_then(serde_json::Value::as_bool)
                    != Some(false) =>
                {
                    list = true;
                }
                "-p" => {
                    self.fail(&mut o, name, "invalid_option", x1("option", "-p"), 2);
                    self.special_failed(name);
                    return o;
                }
                "--" => {
                    args = args.get(1..).unwrap_or_default();
                    break;
                }
                "-l" => {
                    o.missing = Some(MissReason::UnsupportedArguments);
                    return o;
                }
                _ => break,
            }
            args = args.get(1..).unwrap_or_default();
        }
        let conditions = |spec: &str, err: bool| -> Option<(usize, &'static str)> {
            if err && spec.eq_ignore_ascii_case("ERR") {
                return Some((SIGNALS.len(), "ERR"));
            }
            signal(spec)
        };
        let err = self.has_err_trap();
        if list || args.is_empty() {
            let wanted: Vec<&str> = args
                .iter()
                .filter_map(|a| conditions(a, err).map(|(_, n)| n))
                .collect();
            let traps: Vec<(String, String)> = self
                .traps
                .iter()
                .filter(|(k, _)| wanted.is_empty() || wanted.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (cond, command) in traps {
                let mut x = x1("command", command.replace('\'', "'\\''"));
                x.insert("number", Value::from(signal(&cond).map(|(n, _)| n as u64)));
                x.insert("signal", Value::from(cond));
                self.say(&mut o, name, "line", x, 0, true, false);
            }
            return o;
        }
        // `trap INT` and `trap 2 15` reset; otherwise the first argument is the action.
        let reset = args.len() == 1 && conditions(&args[0], err).is_some()
            || args
                .first()
                .is_some_and(|a| !a.is_empty() && a.bytes().all(|b| b.is_ascii_digit()));
        let (action, signals) = if reset {
            ("-", args)
        } else {
            (
                args.first().map(String::as_str).unwrap_or_default(),
                args.get(1..).unwrap_or_default(),
            )
        };
        if signals.is_empty() {
            self.fail(&mut o, name, "usage", BTreeMap::new(), 2);
            return o;
        }
        for spec in signals {
            let Some((_, condition)) = conditions(spec, err) else {
                self.fail(&mut o, name, "bad_signal", x1("signal", spec.clone()), 1);
                continue;
            };
            if action == "-" {
                self.traps.shift_remove(condition);
            } else {
                self.traps.insert(condition.to_owned(), action.to_owned());
            }
        }
        o
    }

    /// `kill [-s SIG | -SIG] pid|%job…`.
    pub(super) async fn b_kill(
        &mut self,
        name: &str,
        args: &[String],
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut o = Outcome::default();
        let mut i = 0;
        let mut sig = (15, "TERM");
        if let Some(a) = args.first() {
            let spec = match a.as_str() {
                "-s" | "-n" => {
                    i = 2;
                    args.get(1).map(String::as_str)
                }
                "--" => {
                    i = 1;
                    None
                }
                "-l" | "-L" => {
                    self.signal_names(name, args.get(1..).unwrap_or_default(), &mut o);
                    return o;
                }
                s if s.starts_with('-') && s.len() > 1 => {
                    i = 1;
                    s.get(1..)
                }
                _ => None,
            };
            if let Some(spec) = spec {
                match signal(spec) {
                    Some(s) => sig = s,
                    None => {
                        self.fail(&mut o, name, "bad_signal", x1("signal", spec.to_owned()), 1);
                        return o;
                    }
                }
            }
        }
        let targets = args.get(i..).unwrap_or_default();
        if targets.is_empty() {
            self.fail(&mut o, name, "usage", BTreeMap::new(), 2);
            return o;
        }
        for t in targets {
            let job = match t.strip_prefix('%') {
                Some(n) => self.jobs.iter().position(|j| n.parse() == Ok(j.n)),
                None => self.jobs.iter().position(|j| t.parse() == Ok(j.pid)),
            };
            if let Some(k) = job {
                let now = self.now_ms();
                let line = self.line_number();
                // Signal 0 only asks whether the job is there.
                if sig.0 != 0
                    && !matches!(sig.1, "CONT" | "STOP" | "CHLD" | "WINCH")
                    && let Some(j) = self.jobs.get_mut(k)
                {
                    j.killed = true;
                    j.killed_line = line;
                    j.done_at = now;
                    j.status = 128 + i32::try_from(sig.0).unwrap_or(0);
                }
                continue;
            }
            if t.parse() == Ok(self.pid) {
                self.signal_self(sig, out, io).await;
                continue;
            }
            if t.parse::<i64>().is_err() {
                if t.starts_with('%') && self.d.text(name, "no_such_job").is_some() {
                    self.fail(&mut o, name, "no_such_job", x1("arg", t.clone()), 1);
                    continue;
                }
                if self.d.text(name, "bad_job").is_some() {
                    self.fail(&mut o, name, "bad_job", x1("arg", t.clone()), 1);
                    continue;
                }
            }
            // A process of the persona's table: the decoy's own `ps` lists it.
            let known = t.parse::<u64>().ok().filter(|pid| {
                self.facts
                    .get("processes")
                    .and_then(Json::as_array)
                    .is_some_and(|l| {
                        l.iter()
                            .any(|p| p.get("pid").and_then(Json::as_u64) == Some(*pid))
                    })
            });
            if known.is_none() {
                self.fail(&mut o, name, "no_such_process", x1("pid", t.clone()), 1);
            } else if self.user.uid != 0 {
                self.fail(&mut o, name, "not_permitted", x1("pid", t.clone()), 1);
            }
        }
        // A shell the signal ended reports the signal, not how `kill` went.
        if let Some(status) = self.killed {
            o.status = status;
        }
        o
    }

    /// `kill -l`: the dialect's list, or the name of each number (the number of each name).
    fn signal_names(&mut self, name: &str, asked: &[String], o: &mut Outcome) {
        if asked.is_empty() {
            self.say(o, name, "list", BTreeMap::new(), 0, true, false);
            return;
        }
        for a in asked.iter().take(64) {
            // An exit status of 128+n names the signal n.
            let spec = match a.parse::<u32>() {
                Ok(n) if n > 128 => (n - 128).to_string(),
                _ => a.clone(),
            };
            match signal(&spec) {
                Some((number, signal_name)) => {
                    let line = if a.parse::<u32>().is_ok() {
                        signal_name.to_owned()
                    } else {
                        number.to_string()
                    };
                    o.stdout.extend_from_slice(format!("{line}\n").as_bytes());
                }
                None => self.fail(o, name, "bad_signal", x1("signal", a.clone()), 1),
            }
        }
    }

    /// The shell signals itself: its trap, or the signal's default action.
    async fn signal_self(
        &mut self,
        (number, signal): (usize, &'static str),
        out: &mut Response,
        io: &mut dyn Interaction,
    ) {
        if number == 0 {
            return;
        }
        if signal != "KILL"
            && signal != "STOP"
            && let Some(command) = self.traps.get(signal).cloned()
        {
            self.run_trap(&command, out, io).await;
            return;
        }
        match signal {
            "CHLD" | "CONT" | "STOP" | "TSTP" | "TTIN" | "TTOU" | "URG" | "WINCH" => {}
            // An interactive shell ignores these.
            "TERM" | "QUIT" | "INT" if self.interactive => {}
            _ => {
                self.status = 128 + i32::try_from(number).unwrap_or(0);
                self.killed = Some(self.status);
                self.logout = true;
            }
        }
    }

    // -----------------------------------------------------------------------------------
    // Job control
    // -----------------------------------------------------------------------------------

    /// The job `spec` names (`%n`, `n` or nothing for the latest).
    fn job_index(&self, spec: Option<&str>) -> Option<usize> {
        match spec {
            None | Some("%%" | "%+" | "+") => self.jobs.len().checked_sub(1),
            Some("%-" | "-") => self.jobs.len().checked_sub(2),
            Some(s) => {
                let n: usize = s.strip_prefix('%').unwrap_or(s).parse().ok()?;
                self.jobs.iter().position(|j| j.n == n)
            }
        }
    }

    /// `fg` and `bg`. Jobs never stop in the emulation (there is no `^Z`), so `fg` waits
    /// for a running job and `bg` finds it already in the background.
    pub(super) fn b_fg_bg(&mut self, imp: &str, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        if !self.interactive {
            self.fail(&mut o, name, "no_job_control", BTreeMap::new(), 1);
            return o;
        }
        let spec = args.first().map(String::as_str);
        let Some(k) = self.job_index(spec) else {
            let x = x1("job", spec.unwrap_or("current").to_owned());
            self.fail(&mut o, name, "no_such_job", x, 1);
            return o;
        };
        let Some(job) = self.jobs.get(k).cloned() else {
            return o;
        };
        let mut x = x1("n", job.n);
        x.insert("command", Value::from(job.text.clone()));
        x.insert("pid", Value::from(job.pid));
        if imp == "bg" {
            self.say(&mut o, name, "already", x, 0, true, true);
            o.status = 0;
            return o;
        }
        let now = self.now_ms();
        self.say(&mut o, name, "line", x, 0, true, false);
        o.delay_ms = job.done_at.saturating_sub(now);
        o.status = job.status;
        self.jobs.remove(k);
        o
    }

    // -----------------------------------------------------------------------------------
    // Process substitution
    // -----------------------------------------------------------------------------------

    /// Sets up `<(src)` or `>(src)` and returns the path that stands for it.
    pub(super) async fn process_substitution(
        &mut self,
        src: &[u8],
        input: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> String {
        if self.proc_subs.len() >= MAX_PROC_SUBS {
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "nesting_limit".into(),
                detail: "process substitution".into(),
            });
            return "/dev/null".into();
        }
        let first = self
            .d
            .option("procsubst", "first_fd")
            .and_then(Json::as_u64)
            .unwrap_or(63);
        let path = format!(
            "/dev/fd/{}",
            first.saturating_sub(self.proc_subs.len() as u64)
        );
        // The slot is taken first, so that substitutions nested inside get their own.
        self.proc_subs.push(ProcSub {
            path: path.clone(),
            data: Vec::new(),
            sink: (!input).then(|| src.to_vec()),
        });
        let slot = self.proc_subs.len() - 1;
        if input {
            let data = self.capture_output(src, out, io).await;
            if let Some(p) = self.proc_subs.get_mut(slot) {
                p.data = data;
            }
        }
        path
    }

    /// Ends the process substitutions opened after the first `mark`: each `>(…)` now runs
    /// with what was written to it as its standard input.
    pub(super) async fn close_proc_subs(
        &mut self,
        mark: usize,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) {
        if self.proc_subs.len() <= mark {
            return;
        }
        let done = self.proc_subs.split_off(mark);
        let status = self.status;
        for p in done {
            let Some(src) = p.sink else { continue };
            self.stdin_stack.push((Arc::new(p.data), 0));
            let output = self.capture_output(&src, out, io).await;
            self.stdin_stack.pop();
            self.emit_out(out, &output);
        }
        self.status = status;
    }

    /// The open substitution `path` names.
    pub(super) fn proc_sub(&mut self, path: &str) -> Option<&mut ProcSub> {
        self.proc_subs.iter_mut().find(|p| p.path == path)
    }

    /// Milliseconds on the session's monotonic clock.
    pub(super) fn now_ms(&self) -> u64 {
        u64::try_from(self.ctx.env.monotonic().as_millis()).unwrap_or(u64::MAX)
    }
}
