//! Programs and batch files of the virtual filesystem: how a name is looked up, how a
//! `.bat`/`.cmd` file is interpreted (labels, `goto`, `call`, `shift`, `setlocal`) and what
//! "running" anything else reports. Nothing is ever executed on the host.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use minijinja::value::Value;
use rsh_base::BoxFuture;
use sha2::{Digest, Sha256};

use super::engine::{CmdEngine, Flow, Out, Res, Snapshot, WinPath};
use super::parse::{self, ParseError};
use crate::engine::Interaction;
use crate::event::{MissReason, ResponseSource, ShellEvent};
use crate::hooks::{ExecKind, ExecOutcome, ExecRequest};
use crate::shell::{FileKind, VPath, attribute};

/// `setlocal` levels one batch context may hold.
const MAX_LOCALS: usize = 32;
/// Lines one parenthesised block of a batch file may span.
const MAX_BLOCK_LINES: usize = 256;

/// A batch file, read once.
#[derive(Debug)]
pub(super) struct Script {
    path: WinPath,
    lines: Vec<String>,
    /// Label (lower case) → the lines defining it, in order.
    labels: HashMap<String, Vec<usize>>,
}

impl Script {
    fn new(path: WinPath, text: &str) -> Self {
        let lines: Vec<String> = text
            .split('\n')
            .map(|l| l.trim_end_matches('\r').to_owned())
            .collect();
        let mut labels: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, line) in lines.iter().enumerate() {
            let Some(rest) = line.trim_start().strip_prefix(':') else {
                continue;
            };
            let name = label_name(rest);
            if !name.is_empty() {
                labels.entry(name).or_default().push(i);
            }
        }
        Self {
            path,
            lines,
            labels,
        }
    }

    /// The label's line: the first at or after `from`, else the first of the file.
    fn find(&self, label: &str, from: usize) -> Option<usize> {
        let at = self.labels.get(label)?;
        at.iter()
            .find(|i| **i >= from)
            .or_else(|| at.first())
            .copied()
    }
}

/// The label a `goto` or a definition names: up to a blank or a separator, lower case.
fn label_name(text: &str) -> String {
    text.trim_start()
        .split(|c: char| c.is_whitespace() || matches!(c, ':' | '+' | '=' | ',' | ';'))
        .next()
        .unwrap_or_default()
        .to_lowercase()
}

/// One batch context: the file or `call`ed label being run.
pub(super) struct Frame {
    script: Arc<Script>,
    /// `%0`, `%1`, …
    args: Vec<String>,
    /// `%*`: the argument text as given (`shift` does not change it).
    star: String,
    /// What each open `setlocal` will restore.
    locals: Vec<Snapshot>,
}

impl Frame {
    fn new(script: Arc<Script>, name: &str, rest: &str) -> Self {
        let mut args = vec![name.to_owned()];
        args.extend(split_params(rest));
        Self {
            script,
            args,
            star: rest.trim().to_owned(),
            locals: Vec::new(),
        }
    }
}

/// Batch parameters: separated by blanks, `,` `;` `=`; quotes group and stay.
fn split_params(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in text.chars() {
        if c == '"' {
            quoted = !quoted;
        }
        if !quoted && (c.is_whitespace() || matches!(c, ',' | ';' | '=')) {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push(c);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// A file a command name leads to.
pub(super) struct Program {
    shown: WinPath,
    vp: VPath,
}

impl Program {
    pub(super) fn dir(&self) -> WinPath {
        self.shown.parent()
    }

    fn extension(&self) -> String {
        self.shown
            .name()
            .and_then(|n| n.rfind('.').and_then(|i| n.get(i..)))
            .unwrap_or_default()
            .to_ascii_lowercase()
    }

    pub(super) fn is_batch(&self) -> bool {
        matches!(self.extension().as_str(), ".bat" | ".cmd")
    }
}

/// Whether a command name says where it is (`x\y`, `C:y`).
pub(super) fn has_path(name: &str) -> bool {
    name.contains(['\\', '/']) || name.get(1..2) == Some(":")
}

impl CmdEngine {
    // ---------------------------------------------------------------------------------------
    // Lookup
    // ---------------------------------------------------------------------------------------

    /// The directories of `PATH`, as virtual paths.
    fn path_dirs(&self) -> Vec<(WinPath, VPath)> {
        self.get_var("PATH")
            .unwrap_or_default()
            .split(';')
            .take(64)
            .filter_map(|p| self.resolve(p.trim()).ok())
            .map(|(vp, shown)| (shown, vp))
            .collect()
    }

    /// Whether `dir` is one of the `PATH` directories (where the dialect's commands live).
    pub(super) fn in_path(&self, dir: &WinPath) -> bool {
        let Ok((vp, _)) = self.locate(dir) else {
            return false;
        };
        self.path_dirs().iter().any(|(_, d)| *d == vp)
    }

    /// The file `name` runs: at its path, or in the current directory and then `PATH`,
    /// trying the `PATHEXT` extensions.
    pub(super) fn find_program(&self, name: &str, here_only: bool) -> Option<Program> {
        let name = name.trim_matches('"');
        if name.is_empty() || super::engine::has_wildcard(name) {
            return None;
        }
        let exts: Vec<String> = self
            .get_var("PATHEXT")
            .unwrap_or_else(|| self.d.dialect.pathext.clone())
            .split(';')
            .filter(|e| !e.is_empty())
            .take(32)
            .map(str::to_owned)
            .collect();
        let last = name.rsplit(['\\', '/', ':']).next().unwrap_or(name);
        let mut suffixes: Vec<&str> = Vec::new();
        if last.contains('.') {
            suffixes.push("");
        }
        suffixes.extend(exts.iter().map(String::as_str));
        let mut dirs: Vec<Option<WinPath>> = Vec::new();
        if has_path(name) {
            dirs.push(None);
        } else {
            dirs.push(Some(self.cwd_path()));
            if !here_only {
                dirs.extend(self.path_dirs().into_iter().map(|(d, _)| Some(d)));
            }
        }
        for dir in dirs {
            for suffix in &suffixes {
                let candidate = format!("{name}{suffix}");
                let wp = match &dir {
                    None => self.parse_win(&candidate).ok()?,
                    Some(d) => d.join(&candidate),
                };
                let Ok((vp, shown)) = self.locate(&wp) else {
                    continue;
                };
                if self.fs.stat(&vp).is_ok_and(|m| m.kind == FileKind::File) {
                    return Some(Program { shown, vp });
                }
            }
        }
        None
    }

    // ---------------------------------------------------------------------------------------
    // Running
    // ---------------------------------------------------------------------------------------

    /// Runs `program`, invoked as `name` with the argument text `rest`. `called`: by
    /// `call`, which comes back to the batch file it is in.
    pub(super) fn run_program<'a>(
        &'a mut self,
        program: Program,
        name: &'a str,
        rest: &'a str,
        called: bool,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Res> {
        Box::pin(async move {
            let mut argv = vec![name.to_owned()];
            argv.extend(parse::split_args(rest, false));
            let data = match self.read_file(&program.vp) {
                Ok(d) => d,
                Err(e) => {
                    let mut r = Res::default();
                    let shown = program.shown.show();
                    self.fail_path(&mut r, "program", Self::err_key(e, true), &shown, 1);
                    self.report_exec(&program.vp.to_string(), &argv, None, "other", "denied");
                    return r;
                }
            };
            let batch = program.is_batch();
            let kind = match () {
                () if batch => "batch",
                () if data.starts_with(b"MZ") => "pe",
                () => "other",
            };
            let sha = hex::encode(Sha256::digest(&data));
            let path = program.vp.to_string();
            let cwd = self
                .locate(&self.cwd_path())
                .map(|(vp, _)| vp.to_string())
                .unwrap_or_default();
            let request = ExecRequest {
                decoy_id: self.ctx.conn.decoy_id.clone(),
                session_id: self.ctx.conn.session_id.clone(),
                path: path.clone(),
                argv: argv.clone(),
                sha256: sha.clone(),
                size: data.len() as u64,
                kind: if batch {
                    ExecKind::Script {
                        interpreter: Some("cmd".to_owned()),
                    }
                } else {
                    ExecKind::Other
                },
                cwd,
                user: self.persona.user.clone(),
            };
            let decision = self.ctx.hooks.exec.on_exec(&request).await;
            if let ExecOutcome::Output {
                stdout,
                stderr,
                exit_status,
                synthetic,
            } = decision
            {
                self.report_exec(&path, &argv, Some(sha), kind, "hook_output");
                self.note_source(if synthetic {
                    ResponseSource::Synthetic
                } else {
                    ResponseSource::Real
                });
                return Res {
                    stdout,
                    stderr,
                    status: exit_status,
                    ..Res::default()
                };
            }
            if batch {
                self.report_exec(&path, &argv, Some(sha), kind, "interpreted");
                let limit = self.ctx.limits.max_batch_bytes;
                if data.len() > limit {
                    self.anomaly("batch_truncated", format!("{path}: {} bytes", data.len()));
                }
                let text = String::from_utf8_lossy(data.get(..limit).unwrap_or(&data)).into_owned();
                let script = Arc::new(Script::new(program.shown, &text));
                let frame = Frame::new(script, name, rest);
                // A batch file that starts another without `call` does not come back.
                if !called && !self.batch.is_empty() && self.capture == 0 {
                    self.flow = Some(Flow::Transfer(Box::new(frame)));
                    return Res::keep(self.status);
                }
                let out = self.run_batch(frame, 0, io).await;
                if !called && !self.batch.is_empty() && self.flow.is_none() {
                    self.flow = Some(Flow::Return);
                }
                return self.collected(out);
            }
            self.report_exec(&path, &argv, Some(sha), kind, "outcome");
            // A program image, an `.exe`/`.com` that is none, or a file opened by its type.
            let key = match kind {
                "pe" => "run",
                _ if matches!(program.extension().as_str(), ".exe" | ".com") => "invalid",
                _ => "open",
            };
            let mut x = BTreeMap::new();
            x.insert("path", Value::from(program.shown.show()));
            x.insert("name", Value::from(name.to_owned()));
            x.insert("args", crate::template::to_value(&argv));
            let mut r = Res::default();
            match self.text("program", key, x) {
                Some(t) => {
                    if key == "invalid" {
                        r.stderr = t.into_bytes();
                    } else {
                        r.stdout = t.into_bytes();
                    }
                    r.status = self.d.status("program", key).unwrap_or(0);
                }
                None => r.missing = Some(MissReason::NotCaptured),
            }
            r
        })
    }

    fn report_exec(
        &self,
        path: &str,
        argv: &[String],
        sha256: Option<String>,
        kind: &str,
        outcome: &str,
    ) {
        self.ctx.emit(ShellEvent::ExecutionAttempt {
            path: path.to_owned(),
            argv: argv.to_vec(),
            sha256,
            kind: kind.to_owned(),
            detail: None,
            outcome: outcome.to_owned(),
        });
    }

    /// Reports a path that leads to no file.
    pub(super) fn report_missing_program(&self, name: &str, rest: &str) {
        let mut argv = vec![name.to_owned()];
        argv.extend(parse::split_args(rest, false));
        let path = self
            .resolve(name)
            .map_or_else(|_| name.to_owned(), |(vp, _)| vp.to_string());
        self.report_exec(&path, &argv, None, "other", "not_found");
    }

    /// Output a nested run could not show yet, as one command's result.
    fn collected(&mut self, mut out: Out) -> Res {
        if out.cut {
            self.note_cut();
        }
        let mut r = Res::keep(self.status);
        r.stdout = out.take_stdout();
        for (_, b, d) in out.chunks {
            r.stderr.extend(b);
            r.delay_ms = r.delay_ms.saturating_add(d);
        }
        r
    }

    /// Interprets the batch context `frame` from line `start`.
    fn run_batch<'a>(
        &'a mut self,
        frame: Frame,
        start: usize,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Out> {
        Box::pin(async move {
            let max = self.ctx.limits.max_output_bytes;
            let mut out = Out::default();
            if self.contexts >= self.ctx.limits.max_call_depth {
                return self.refused_output("batch");
            }
            // The echo setting of the command line is not the batch file's to keep.
            let echo_before = self.batch.is_empty().then_some(self.echo_on);
            self.batch.push(frame);
            self.contexts += 1;
            let mut pc = start;
            while !self.halted() {
                let Some(script) = self.batch.last().map(|f| f.script.clone()) else {
                    break;
                };
                let Some(first) = script.lines.get(pc) else {
                    break;
                };
                pc += 1;
                let trimmed = first.trim_start();
                if trimmed.is_empty() || trimmed.starts_with(':') {
                    // Lines that run nothing count too: a `goto` loop walks them again.
                    if !self.spend() {
                        break;
                    }
                    self.ctx.meter.give_turn().await;
                    continue;
                }
                let quiet = trimmed.starts_with('@');
                let (block, parsed) = self.read_block(&script, first, &mut pc);
                if self.echo_on && !quiet {
                    let mut x = BTreeMap::new();
                    x.insert("line", Value::from(block.clone()));
                    x.insert("prompt", Value::from(self.prompt()));
                    if let Some(t) = self.text("batch", "echo_line", x) {
                        let mut o = Out::default();
                        o.push(crate::engine::Stream::Stdout, t.into_bytes(), 0, max);
                        let o = self.show(o, io).await;
                        out.extend(o, max);
                    }
                }
                match parsed {
                    Ok(node) => {
                        let o = self.run_node(&node, None, io).await;
                        out.extend(o, max);
                    }
                    Err(e) => {
                        let o = self.syntax_error(&e).await;
                        let o = self.show(o, io).await;
                        out.extend(o, max);
                        self.flow = Some(Flow::Terminate);
                    }
                }
                match self.flow.take() {
                    None => {}
                    Some(Flow::Return) => break,
                    Some(Flow::Terminate) => {
                        self.flow = Some(Flow::Terminate);
                        break;
                    }
                    Some(Flow::Goto(label)) => match script.find(&label, pc) {
                        Some(i) => pc = i + 1,
                        None => {
                            let mut r = Res::default();
                            let mut x = BTreeMap::new();
                            x.insert("label", Value::from(label));
                            self.fail(&mut r, "goto", "label_not_found", x, 1);
                            self.status = r.status;
                            let mut o = Out::default();
                            o.push(crate::engine::Stream::Stderr, r.stderr, 0, max);
                            let o = self.show(o, io).await;
                            out.extend(o, max);
                            self.flow = Some(Flow::Terminate);
                            break;
                        }
                    },
                    Some(Flow::Transfer(next)) => {
                        self.end_locals();
                        if let Some(top) = self.batch.last_mut() {
                            *top = *next;
                        }
                        pc = 0;
                    }
                }
            }
            self.end_locals();
            self.batch.pop();
            self.contexts = self.contexts.saturating_sub(1);
            if self.batch.is_empty() {
                self.flow = None;
                if let Some(e) = echo_before {
                    self.echo_on = e;
                }
            }
            out
        })
    }

    /// The command starting with `first`: continuation lines (`^`) and the lines of an open
    /// parenthesised block are read, percent-expanded and parsed with it.
    fn read_block(
        &mut self,
        script: &Script,
        first: &str,
        pc: &mut usize,
    ) -> (String, Result<parse::Node, ParseError>) {
        let cap = self.ctx.limits.max_line_bytes.saturating_mul(16);
        let mut block = String::new();
        let mut line = first.to_owned();
        let mut count = 0usize;
        loop {
            self.charge(block.len() as u64 + line.len() as u64 + 16);
            while line.len() < cap && line.chars().rev().take_while(|c| *c == '^').count() % 2 == 1
            {
                let Some(next) = script.lines.get(*pc) else {
                    break;
                };
                *pc += 1;
                line.pop();
                line.push_str(next);
            }
            if !block.is_empty() {
                block.push('\n');
            }
            let room = cap.saturating_sub(block.len());
            block.push_str(&self.expand_batch(&line, room));
            let parsed = parse::parse(
                &block,
                self.ctx.limits.max_syntax_depth,
                self.ctx.limits.max_commands_per_line,
            );
            count += 1;
            let open = matches!(
                &parsed,
                Err(ParseError::Syntax { key, .. }) if *key == "unbalanced_parenthesis"
            );
            match script.lines.get(*pc) {
                Some(next) if open && count < MAX_BLOCK_LINES && block.len() < cap => {
                    *pc += 1;
                    line = next.clone();
                }
                _ => {
                    let shown = block.trim_start().trim_start_matches('@').to_owned();
                    return (shown, parsed);
                }
            }
        }
    }

    /// Percent expansion with the rules of a batch file.
    fn expand_batch(&self, line: &str, max: usize) -> String {
        let lookup = |n: &str| self.get_var(n);
        let param = |n: Option<usize>, letters: Option<&str>| {
            let Some(frame) = self.batch.last() else {
                return String::new();
            };
            let Some(n) = n else {
                return frame.star.clone();
            };
            let value = frame.args.get(n).cloned().unwrap_or_default();
            match letters {
                None => value,
                Some(_) if value.is_empty() => value,
                // `%~…0` names the batch file itself.
                Some(l) if n == 0 && !value.starts_with(':') => {
                    self.modify(&frame.script.path.show(), l)
                }
                Some(l) => self.modify(&value, l),
            }
        };
        parse::expand_batch(line, &lookup, &param, max)
    }

    /// `%~lettersN` and `%%~lettersv`: the value without quotes, or parts of the file it
    /// names. Attribute and time renderings are the dialect's (`param.attributes`,
    /// `param.time_format`).
    pub(super) fn modify(&self, value: &str, letters: &str) -> String {
        let bare = value.trim_matches('"');
        if letters.is_empty() {
            return bare.to_owned();
        }
        let Ok(wp) = self.parse_win(bare) else {
            return bare.to_owned();
        };
        let found = self
            .locate(&wp)
            .ok()
            .and_then(|(vp, s)| self.fs.stat(&vp).ok().map(|m| (s, m)));
        let shown = found
            .as_ref()
            .map_or_else(|| wp.clone(), |(s, _)| s.clone());
        let mut parts: Vec<String> = Vec::new();
        let has = |c: char| letters.contains(c);
        if let Some((_, m)) = &found {
            if has('a') {
                let bits = self.attributes_of(m);
                let mut x = BTreeMap::new();
                x.insert("is_dir", Value::from(m.kind == FileKind::Dir));
                x.insert("readonly", Value::from(bits & attribute::READONLY != 0));
                x.insert("hidden", Value::from(bits & attribute::HIDDEN != 0));
                x.insert("system", Value::from(bits & attribute::SYSTEM != 0));
                x.insert("archive", Value::from(bits & attribute::ARCHIVE != 0));
                if let Some(t) = self.text("param", "attributes", x) {
                    parts.push(t);
                }
            }
            if has('t')
                && let Some(fmt) = self.opt_str("param", "time_format")
            {
                parts.push(self.format_time(m.mtime, &fmt));
            }
            if has('z') {
                parts.push(m.size.to_string());
            }
        }
        let mut path = String::new();
        let only_full = !letters.chars().any(|c| "dpnxatz".contains(c));
        if has('f') || only_full {
            path = shown.show();
        } else {
            let name = shown.name().unwrap_or_default();
            let dot = name.rfind('.').unwrap_or(name.len());
            if has('d') {
                path.push(shown.drive);
                path.push(':');
            }
            if has('p') {
                path.push('\\');
                for c in shown.parent().comps {
                    path.push_str(&c);
                    path.push('\\');
                }
            }
            if has('n') {
                path.push_str(name.get(..dot).unwrap_or_default());
            }
            if has('x') {
                path.push_str(name.get(dot..).unwrap_or_default());
            }
        }
        if !path.is_empty() {
            parts.push(path);
        }
        parts.join(" ")
    }

    // ---------------------------------------------------------------------------------------
    // Batch commands
    // ---------------------------------------------------------------------------------------

    /// `goto label`; `goto :eof` leaves the context. Outside a batch file it does nothing.
    pub(super) fn b_goto(&mut self, rest: &str) -> Res {
        if !self.batch.is_empty() {
            let t = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
            let eof = t.starts_with(':') && label_name(t.get(1..).unwrap_or_default()) == "eof";
            let label = label_name(t.strip_prefix(':').unwrap_or(t));
            self.flow = Some(if eof || label.is_empty() {
                Flow::Return
            } else {
                Flow::Goto(label)
            });
        }
        Res::keep(self.status)
    }

    /// `call :label args`, `call file args`, `call command`.
    pub(super) async fn b_call(&mut self, rest: &str, io: &mut dyn Interaction) -> Res {
        let text = rest.trim_start();
        if let Some(target) = text.strip_prefix(':') {
            return Box::pin(self.call_label(target, io)).await;
        }
        // `call` expands percent signs once more.
        let max = self.ctx.limits.max_line_bytes.saturating_mul(4);
        let text = if self.batch.is_empty() {
            self.expand_percent(text)
        } else {
            self.expand_batch(text, max)
        };
        if text.trim().is_empty() {
            return Res::keep(self.status);
        }
        let known = |n: &str| self.command_key(n).is_some();
        let (name, args) = parse::split_name(&text, &known);
        let clean = name.replace('"', "");
        if self.command_key(&clean).is_none()
            && let Some(program) = self.find_program(&clean, false)
        {
            return self.run_program(program, &clean, &args, true, io).await;
        }
        if self.depth >= self.ctx.limits.max_nesting {
            return self.nesting_refused("call");
        }
        self.depth += 1;
        let r = self.run_simple(&text, None, io).await;
        self.depth -= 1;
        r
    }

    async fn call_label(&mut self, target: &str, io: &mut dyn Interaction) -> Res {
        let mut r = Res::default();
        let Some(script) = self.batch.last().map(|f| f.script.clone()) else {
            self.fail(&mut r, "call", "outside_batch", BTreeMap::new(), 1);
            return r;
        };
        let label = label_name(target);
        let rest = target
            .split_once(|c: char| c.is_whitespace())
            .map_or("", |(_, rest)| rest);
        let start = match script.find(&label, 0) {
            _ if label == "eof" => script.lines.len(),
            Some(i) => i + 1,
            None => {
                let mut x = BTreeMap::new();
                x.insert("label", Value::from(label));
                self.fail(&mut r, "goto", "label_not_found", x, 1);
                return r;
            }
        };
        let frame = Frame::new(script, &format!(":{label}"), rest);
        let out = self.run_batch(frame, start, io).await;
        self.collected(out)
    }

    pub(super) fn b_shift(&mut self, rest: &str) -> Res {
        let from = rest
            .trim()
            .strip_prefix('/')
            .and_then(|n| n.parse::<usize>().ok())
            .unwrap_or(0);
        if let Some(frame) = self.batch.last_mut()
            && from < frame.args.len()
        {
            frame.args.remove(from);
        }
        Res::keep(self.status)
    }

    /// `setlocal [ENABLEDELAYEDEXPANSION|…]` and `endlocal`; both act in batch files only.
    pub(super) fn b_setlocal(&mut self, rest: &str) -> Res {
        let saved = self.snapshot();
        let Some(frame) = self.batch.last_mut() else {
            return Res::keep(self.status);
        };
        if frame.locals.len() >= MAX_LOCALS {
            self.anomaly("nesting_limit", "setlocal".to_owned());
            return Res::keep(self.status);
        }
        frame.locals.push(saved);
        for arg in parse::split_args(rest, false) {
            match arg.to_ascii_lowercase().as_str() {
                "enabledelayedexpansion" => self.delayed = true,
                "disabledelayedexpansion" => self.delayed = false,
                _ => {}
            }
        }
        Res::keep(self.status)
    }

    pub(super) fn b_endlocal(&mut self) -> Res {
        if let Some(s) = self.batch.last_mut().and_then(|f| f.locals.pop()) {
            self.restore_local(s);
        }
        Res::keep(self.status)
    }

    /// Ends every `setlocal` of the current context.
    fn end_locals(&mut self) {
        let first = self
            .batch
            .last_mut()
            .and_then(|f| f.locals.drain(..).next());
        if let Some(s) = first {
            self.restore_local(s);
        }
    }

    /// `endlocal` restores everything but the echo setting.
    fn restore_local(&mut self, s: Snapshot) {
        let echo = self.echo_on;
        self.restore(s);
        self.echo_on = echo;
    }
}
