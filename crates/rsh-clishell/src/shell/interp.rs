//! Compound commands, functions, background jobs, and the built-ins that belong to the
//! language (`test`, `read`, `local`, `return`, `shift`, `set`, `break`, `continue`,
//! `eval`, `let`, `jobs`, `wait`, `seq`, `expr`).
//!
//! Every loop iteration spends the line's command budget, nesting is bounded by
//! `max_call_depth`, and every message is a dialect text.

use std::collections::BTreeMap;
use std::sync::Arc;

use minijinja::value::Value;
use rsh_base::BoxFuture;

use super::engine::{Dest, Flow, Job, Outcome, Routing, ShellEngine};
use super::fs::FileKind;
use super::syntax::{self, AndOr, CaseEnd, Compound, ParseLimits, Pipeline, SimpleCmd, valid_name};
use crate::engine::{InputLine, Interaction, Response, Stream};
use crate::event::ShellEvent;

fn x1(k: &'static str, v: impl Into<Value>) -> BTreeMap<&'static str, Value> {
    let mut m = BTreeMap::new();
    m.insert(k, v.into());
    m
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// What a body runs.
#[derive(Clone, Copy)]
enum Target<'a> {
    Compound(&'a Compound),
    Cmd(&'a SimpleCmd),
}

/// The text of an and-or list for job reports.
fn and_or_text(ao: &AndOr) -> String {
    fn pipe(p: &Pipeline) -> String {
        let cmds: Vec<String> = p
            .cmds
            .iter()
            .map(|c| {
                let mut w: Vec<String> = c
                    .assigns
                    .iter()
                    .map(|(n, v)| format!("{n}={}", v.display()))
                    .collect();
                w.extend(c.words.iter().map(syntax::Word::display));
                w.extend(c.redirs.iter().map(syntax::Redir::display));
                w.join(" ")
            })
            .collect();
        let s = cmds.join(" | ");
        if p.negate { format!("! {s}") } else { s }
    }
    let mut s = pipe(&ao.first);
    for (l, p) in &ao.rest {
        s.push_str(match l {
            syntax::Logic::And => " && ",
            syntax::Logic::Or => " || ",
        });
        s.push_str(&pipe(p));
    }
    s
}

impl ShellEngine {
    // -----------------------------------------------------------------------------------
    // Compound commands
    // -----------------------------------------------------------------------------------

    pub(super) async fn run_compound_cmd(
        &mut self,
        cmd: &SimpleCmd,
        c: &Compound,
        stdin: Option<Vec<u8>>,
        last: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> (Vec<u8>, i32) {
        if !self.spend() {
            return (Vec::new(), 1);
        }
        if let Compound::Function { name, body } = c {
            return self.define_function(name, body, out).await;
        }
        let routing = match self.redirections(&cmd.redirs, stdin, out, io).await {
            Ok(r) => r,
            Err(o) => return self.finish_error(o, &[], out).await,
        };
        if !self.enter_call(out).await {
            return (Vec::new(), self.status);
        }
        let r = self
            .with_routing(routing, last, Target::Compound(c), out, io)
            .await;
        self.call_depth -= 1;
        r
    }

    /// Counts one level of run-time nesting; false (reported) past the limit.
    async fn enter_call(&mut self, out: &mut Response) -> bool {
        if self.call_depth >= self.ctx.limits.max_call_depth {
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "nesting_limit".into(),
                detail: "compound commands and functions".into(),
            });
            let x = x1("limit", self.ctx.limits.max_call_depth);
            self.expansion_error("nesting_limit", x, out).await;
            self.expand_failed = false;
            return false;
        }
        self.call_depth += 1;
        true
    }

    async fn define_function(
        &mut self,
        name: &str,
        body: &SimpleCmd,
        out: &mut Response,
    ) -> (Vec<u8>, i32) {
        if !self.funcs.contains_key(name) && self.funcs.len() >= self.ctx.limits.max_functions {
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "function_limit".into(),
                detail: name.to_owned(),
            });
            let _ = out;
            self.status = 1;
            return (Vec::new(), 1);
        }
        self.funcs.insert(name.to_owned(), Arc::new(body.clone()));
        self.status = 0;
        (Vec::new(), 0)
    }

    /// Runs a body with its standard streams routed: straight to the response when nothing
    /// is redirected and it ends the pipeline, captured otherwise.
    async fn with_routing(
        &mut self,
        routing: Routing,
        last: bool,
        target: Target<'_>,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> (Vec<u8>, i32) {
        let direct = last && routing.d1 == Dest::Stdout && routing.d2 == Dest::Stderr;
        let mut routing = routing;
        let pushed = match routing.stdin.take() {
            Some(d) => {
                self.stdin_stack.push((d, 0));
                true
            }
            None => false,
        };
        let piped = if direct {
            self.exec_target(target, out, io).await;
            Vec::new()
        } else {
            let mut sub = Response::default();
            self.capture += 1;
            self.exec_target(target, &mut sub, io).await;
            self.capture -= 1;
            out.degrade_to(sub.source);
            let delay = sub.total_delay_ms();
            if delay > 0 {
                out.push(Stream::Stdout, b"", delay, self.ctx.limits.max_output_bytes);
            }
            self.route(sub.stdout(), sub.stderr(), &routing, out)
        };
        if pushed {
            self.stdin_stack.pop();
        }
        (piped, self.status)
    }

    async fn exec_target(&mut self, t: Target<'_>, out: &mut Response, io: &mut dyn Interaction) {
        match t {
            Target::Compound(c) => self.exec_compound(c, out, io).await,
            Target::Cmd(c) => {
                let to_tty = self.tty && self.capture == 0;
                let (o, _) = self.run_command(c, None, true, to_tty, out, io).await;
                out.push(Stream::Stdout, &o, 0, self.ctx.limits.max_output_bytes);
            }
        }
    }

    /// Runs `s` as a condition (`set -e` does not apply).
    async fn run_cond(&mut self, s: &syntax::Script, out: &mut Response, io: &mut dyn Interaction) {
        self.cond_depth += 1;
        self.run_script(s, out, io).await;
        self.cond_depth -= 1;
    }

    /// After a loop body: whether the loop goes on.
    fn loop_continues(&mut self) -> bool {
        match self.flow {
            Flow::Break(n) => {
                self.flow = if n > 1 {
                    Flow::Break(n - 1)
                } else {
                    Flow::None
                };
                false
            }
            Flow::Continue(n) => {
                if n > 1 {
                    self.flow = Flow::Continue(n - 1);
                    false
                } else {
                    self.flow = Flow::None;
                    true
                }
            }
            Flow::Return => false,
            Flow::None => !self.stopped(),
        }
    }

    pub(super) fn exec_compound<'a>(
        &'a mut self,
        c: &'a Compound,
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            match c {
                Compound::Group(s) => self.run_script(s, out, io).await,
                Compound::Subshell(s) => {
                    let saved = (
                        self.vars.clone(),
                        self.cwd.clone(),
                        self.logout,
                        self.funcs.clone(),
                        self.positional.clone(),
                        self.opts,
                    );
                    self.depth += 1;
                    self.run_script(s, out, io).await;
                    self.depth -= 1;
                    let (vars, cwd, logout, funcs, positional, opts) = saved;
                    self.vars = vars;
                    self.cwd = cwd;
                    self.logout = logout;
                    self.funcs = funcs;
                    self.positional = positional;
                    self.opts = opts;
                    if self.flow != Flow::None {
                        self.flow = Flow::None;
                    }
                }
                Compound::If {
                    branches,
                    otherwise,
                } => {
                    for (cond, body) in branches {
                        self.run_cond(cond, out, io).await;
                        if self.stopped() {
                            return;
                        }
                        if self.status == 0 {
                            self.run_script(body, out, io).await;
                            return;
                        }
                    }
                    match otherwise {
                        Some(o) => self.run_script(o, out, io).await,
                        None => self.status = 0,
                    }
                }
                Compound::Loop { until, cond, body } => {
                    let mut status = 0;
                    self.loop_depth += 1;
                    loop {
                        if self.stopped() || !self.spend() {
                            break;
                        }
                        self.run_cond(cond, out, io).await;
                        if self.stopped() {
                            break;
                        }
                        if (self.status == 0) == *until {
                            break;
                        }
                        self.run_script(body, out, io).await;
                        status = self.status;
                        if !self.loop_continues() {
                            break;
                        }
                    }
                    self.loop_depth -= 1;
                    if !self.interrupted {
                        self.status = status;
                    }
                }
                Compound::For { var, words, body } => {
                    let items: Vec<String> = match words {
                        None => self.positional.clone(),
                        Some(ws) => self
                            .expand_words(ws, out, io)
                            .await
                            .iter()
                            .map(|b| lossy(b))
                            .collect(),
                    };
                    if self.expand_failed {
                        self.expand_failed = false;
                        return;
                    }
                    self.status = 0;
                    self.loop_depth += 1;
                    for item in items {
                        if self.stopped() || !self.spend() {
                            break;
                        }
                        self.set_var(var.clone(), item);
                        self.run_script(body, out, io).await;
                        if !self.loop_continues() {
                            break;
                        }
                    }
                    self.loop_depth -= 1;
                }
                Compound::ArithFor {
                    init,
                    cond,
                    step,
                    body,
                } => {
                    if self.arith_word(init, out, io).await.is_none() {
                        self.expand_failed = false;
                        return;
                    }
                    self.status = 0;
                    self.loop_depth += 1;
                    loop {
                        if self.stopped() || !self.spend() {
                            break;
                        }
                        let empty = cond.raw.iter().all(u8::is_ascii_whitespace);
                        if !empty {
                            match self.arith_word(cond, out, io).await {
                                Some(0) => break,
                                Some(_) => {}
                                None => {
                                    self.expand_failed = false;
                                    break;
                                }
                            }
                        }
                        self.run_script(body, out, io).await;
                        if !self.loop_continues() {
                            break;
                        }
                        if self.arith_word(step, out, io).await.is_none() {
                            self.expand_failed = false;
                            break;
                        }
                    }
                    self.loop_depth -= 1;
                }
                Compound::Case { word, arms } => {
                    let v = self.expand_flat(word, out, io).await;
                    if self.expand_failed {
                        self.expand_failed = false;
                        return;
                    }
                    self.status = 0;
                    let mut fall = false;
                    for arm in arms {
                        if self.stopped() {
                            return;
                        }
                        let mut hit = fall;
                        if !hit {
                            for p in &arm.patterns {
                                let (pat, active) = self.expand_pattern(p, out, io).await;
                                if super::engine::fnmatch(&pat, &active, &v) {
                                    hit = true;
                                    break;
                                }
                            }
                        }
                        if !hit {
                            continue;
                        }
                        self.status = 0;
                        self.run_script(&arm.body, out, io).await;
                        match arm.end {
                            CaseEnd::Break => return,
                            CaseEnd::FallThrough => fall = true,
                            CaseEnd::Continue => fall = false,
                        }
                    }
                }
                Compound::Function { name, body } => {
                    self.define_function(name, body, out).await;
                }
                Compound::Arith(w) => match self.arith_word(w, out, io).await {
                    Some(v) => self.status = i32::from(v == 0),
                    None => {
                        self.expand_failed = false;
                    }
                },
            }
        })
    }

    /// Calls a shell function.
    pub(super) async fn call_function(
        &mut self,
        body: Arc<SimpleCmd>,
        argv: &[Vec<u8>],
        routing: Routing,
        last: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> (Vec<u8>, i32) {
        if !self.enter_call(out).await {
            return (Vec::new(), self.status);
        }
        let args: Vec<String> = argv.iter().skip(1).map(|a| lossy(a)).collect();
        let saved_pos = std::mem::replace(&mut self.positional, args);
        self.locals.push(Vec::new());
        self.func_depth += 1;
        let r = self
            .with_routing(routing, last, Target::Cmd(body.as_ref()), out, io)
            .await;
        self.func_depth -= 1;
        if let Some(frame) = self.locals.pop() {
            for (name, old) in frame.into_iter().rev() {
                match old {
                    Some(v) => {
                        self.vars.insert(name, v);
                    }
                    None => {
                        self.vars.shift_remove(&name);
                    }
                }
            }
        }
        self.positional = saved_pos;
        self.call_depth -= 1;
        if self.flow == Flow::Return {
            self.flow = Flow::None;
        }
        (r.0, self.status)
    }

    // -----------------------------------------------------------------------------------
    // Background jobs
    // -----------------------------------------------------------------------------------

    fn now_ms(&self) -> u64 {
        u64::try_from(self.ctx.env.monotonic().as_millis()).unwrap_or(u64::MAX)
    }

    fn next_pid(&mut self) -> u32 {
        let r = rsh_base::random_array::<1>(self.ctx.env.as_ref());
        let step = 1 + u32::from(r.first().copied().unwrap_or(0) % 7);
        self.last_pid = self.last_pid.wrapping_add(step).max(2);
        self.last_pid
    }

    pub(super) async fn run_background(
        &mut self,
        ao: &AndOr,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) {
        let pid = self.next_pid();
        let now = self.now_ms();
        // Only the login shell's own jobs enter its job table; jobs started inside a
        // pipeline element, a substitution or another job belong to that subshell.
        let top = self.depth == 0 && self.capture == 0 && self.bg_depth == 0;
        if top && self.jobs.len() >= self.ctx.limits.max_jobs {
            self.jobs.remove(0);
        }
        let n = (1..=self.ctx.limits.max_jobs.saturating_add(1))
            .find(|k| !self.jobs.iter().any(|j| j.n == *k))
            .unwrap_or(1);
        if top && self.interactive {
            let shell = self.d.dialect.shell_name.clone();
            let mut x = x1("n", n);
            x.insert("pid", Value::from(pid));
            self.notice(&shell, "job_started", x, out).await;
        }
        self.bg_depth += 1;
        let saved_delay = std::mem::take(&mut self.bg_delay);
        self.run_and_or(ao, out, io).await;
        let delay = std::mem::replace(&mut self.bg_delay, saved_delay);
        self.bg_depth -= 1;
        if top {
            self.jobs.push(Job {
                n,
                pid,
                text: and_or_text(ao),
                done_at: now.saturating_add(delay),
                status: self.status,
            });
        }
        self.last_bg_pid = Some(pid);
        self.status = 0;
    }

    /// A shell text written to stderr; a missing text is a miss.
    async fn notice(
        &mut self,
        cmd: &str,
        key: &str,
        extra: BTreeMap<&'static str, Value>,
        out: &mut Response,
    ) {
        let mut o = Outcome::default();
        self.say(&mut o, cmd, key, extra, 0, true, true);
        if let Some(reason) = o.missing.take() {
            let words = vec![cmd.to_owned()];
            self.resolve_miss(&mut o, reason, words, None).await;
        }
        if let Some(s) = o.source {
            out.degrade_to(s);
        }
        let max = self.ctx.limits.max_output_bytes;
        out.push(Stream::Stderr, &o.stderr, 0, max);
        out.push(Stream::Stdout, &o.stdout, 0, max);
    }

    /// Job-completion notices at the end of an interactive line.
    pub(super) async fn report_jobs(&mut self, out: &mut Response) {
        if !self.d.dialect.grammar.background_jobs || self.jobs.is_empty() {
            return;
        }
        let now = self.now_ms();
        let (done, running): (Vec<Job>, Vec<Job>) =
            self.jobs.drain(..).partition(|j| j.done_at <= now);
        self.jobs = running;
        if !self.interactive {
            return;
        }
        let shell = self.d.dialect.shell_name.clone();
        let total = done.len() + self.jobs.len();
        for (k, j) in done.iter().enumerate() {
            let mark = if k + 1 == total {
                "+"
            } else if k + 2 == total {
                "-"
            } else {
                " "
            };
            let mut x = x1("n", j.n);
            x.insert("pid", Value::from(j.pid));
            x.insert("command", Value::from(j.text.clone()));
            x.insert("status", Value::from(j.status));
            x.insert("mark", Value::from(mark));
            self.notice(&shell, "job_done", x, out).await;
        }
    }

    fn b_jobs(&mut self, name: &str) -> Outcome {
        let mut o = Outcome::default();
        let now = self.now_ms();
        let total = self.jobs.len();
        let jobs = self.jobs.clone();
        for (k, j) in jobs.iter().enumerate() {
            let mark = if k + 1 == total {
                "+"
            } else if k + 2 == total {
                "-"
            } else {
                " "
            };
            let mut x = x1("n", j.n);
            x.insert("pid", Value::from(j.pid));
            x.insert("command", Value::from(j.text.clone()));
            x.insert("status", Value::from(j.status));
            x.insert("mark", Value::from(mark));
            x.insert("running", Value::from(j.done_at > now));
            self.say(&mut o, name, "line", x, 0, true, false);
        }
        self.jobs.retain(|j| j.done_at > now);
        o.status = 0;
        o
    }

    fn b_wait(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let now = self.now_ms();
        let wanted: Vec<Job> = if args.is_empty() {
            self.jobs.clone()
        } else {
            let mut v = Vec::new();
            for a in args {
                let found = match a.strip_prefix('%') {
                    Some(n) => self.jobs.iter().find(|j| n.parse() == Ok(j.n)),
                    None => self.jobs.iter().find(|j| a.parse() == Ok(j.pid)),
                };
                match found {
                    Some(j) => v.push(j.clone()),
                    None => {
                        self.fail(&mut o, name, "no_such_job", x1("job", a.clone()), 127);
                        return o;
                    }
                }
            }
            v
        };
        let until = wanted.iter().map(|j| j.done_at).max().unwrap_or(now);
        o.delay_ms = until.saturating_sub(now);
        o.status = if args.is_empty() {
            0
        } else {
            wanted.last().map_or(0, |j| j.status)
        };
        self.jobs.retain(|j| !wanted.iter().any(|w| w.n == j.n));
        o
    }

    // -----------------------------------------------------------------------------------
    // Standard input of commands
    // -----------------------------------------------------------------------------------

    /// Standard input for a command that reads it and has none of its own: what is left of
    /// the input of the enclosing compound, else lines typed at the terminal until end of
    /// input. `Err` when interrupted. `stream` echoes each line as `cat` does.
    pub(super) async fn inherited_stdin(
        &mut self,
        stream: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Result<Option<Vec<u8>>, ()> {
        if let Some((data, pos)) = self.stdin_stack.last_mut() {
            let rest = data.get(*pos..).unwrap_or_default().to_vec();
            *pos = data.len();
            return Ok(Some(rest));
        }
        if self.capture > 0 || self.bg_depth > 0 || !self.interactive {
            return Ok(None);
        }
        if self.flush_out(out, io).await {
            return Err(());
        }
        let max = self.ctx.limits.max_file_bytes;
        let mut data = Vec::new();
        loop {
            match io.read_input(Vec::new(), true).await {
                InputLine::Line(mut l) => {
                    l.push(b'\n');
                    if stream {
                        out.push(Stream::Stdout, &l, 0, self.ctx.limits.max_output_bytes);
                        if self.flush_out(out, io).await {
                            return Err(());
                        }
                    }
                    if data.len().saturating_add(l.len()) > max {
                        break;
                    }
                    data.extend_from_slice(&l);
                }
                InputLine::Eof => break,
                InputLine::Interrupt => {
                    self.interrupt();
                    return Err(());
                }
            }
        }
        Ok(Some(data))
    }

    /// One line of inherited standard input for `read`. `Err` when interrupted.
    async fn read_line_input(
        &mut self,
        stdin: &mut Option<Vec<u8>>,
        prompt: Option<&str>,
        echo: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Result<Option<Vec<u8>>, ()> {
        let take_line = |data: &[u8], pos: &mut usize| -> Option<Vec<u8>> {
            let rest = data.get(*pos..)?;
            if rest.is_empty() {
                return None;
            }
            let n = rest.iter().position(|c| *c == b'\n');
            let line = rest
                .get(..n.unwrap_or(rest.len()))
                .unwrap_or_default()
                .to_vec();
            *pos += n.map_or(rest.len(), |k| k + 1);
            Some(line)
        };
        if let Some(d) = stdin {
            let mut pos = 0;
            let l = take_line(d.as_slice(), &mut pos);
            *d = d.get(pos..).unwrap_or_default().to_vec();
            return Ok(l);
        }
        if let Some((data, pos)) = self.stdin_stack.last_mut() {
            return Ok(take_line(data.as_slice(), pos));
        }
        if self.capture > 0 || self.bg_depth > 0 || !self.interactive {
            return Ok(None);
        }
        if self.flush_out(out, io).await {
            return Err(());
        }
        let p = prompt.map(|p| p.as_bytes().to_vec()).unwrap_or_default();
        match io.read_input(p, echo).await {
            InputLine::Line(l) => Ok(Some(l)),
            InputLine::Eof => Ok(None),
            InputLine::Interrupt => {
                self.interrupt();
                Err(())
            }
        }
    }

    // -----------------------------------------------------------------------------------
    // Language built-ins
    // -----------------------------------------------------------------------------------

    /// Runs the language built-ins; `None` for other implementations.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn language_builtin(
        &mut self,
        imp: &str,
        name: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Option<Outcome> {
        Some(match imp {
            "test" => self.b_test(name, args),
            "read" => self.b_read(name, args, stdin, out, io).await,
            "local" => self.b_local(name, args),
            "return" => self.b_return(name, args),
            "shift" => self.b_shift(name, args),
            "set" => self.b_set(name, args),
            "break" | "continue" => self.b_break(imp, name, args),
            "eval" => {
                let src = args.join(" ");
                self.interpret_same(src.as_bytes(), out, io).await
            }
            "let" => self.b_let(name, args, out).await,
            "jobs" => self.b_jobs(name),
            "wait" => self.b_wait(name, args),
            "seq" => self.b_seq(name, args),
            "expr" => self.b_expr(name, args),
            _ => return None,
        })
    }

    /// `eval`: runs text in the current shell.
    async fn interpret_same(
        &mut self,
        src: &[u8],
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut o = Outcome::default();
        if self.depth >= self.ctx.limits.max_nesting {
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "nesting_limit".into(),
                detail: "eval".into(),
            });
            return o;
        }
        let script = match syntax::parse_with(
            src,
            ParseLimits {
                max_tokens: self.ctx.limits.max_tokens.saturating_mul(8),
                max_commands: self.ctx.limits.max_script_commands,
            },
            &self.parse_options(),
        ) {
            Ok(s) => s,
            Err(e) => return self.parse_error(&e).await,
        };
        self.depth += 1;
        self.run_script(&script, out, io).await;
        self.depth -= 1;
        o.status = self.status;
        o
    }

    fn b_return(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::status(self.status);
        if self.func_depth == 0 && self.depth == 0 {
            self.fail(&mut o, name, "not_in_function", BTreeMap::new(), 1);
            return o;
        }
        if let Some(a) = args.first() {
            match a.parse::<i64>() {
                Ok(n) => o.status = i32::try_from(n.rem_euclid(256)).unwrap_or(0),
                Err(_) => {
                    self.fail(&mut o, name, "numeric_required", x1("arg", a.clone()), 2);
                }
            }
        }
        self.flow = Flow::Return;
        o
    }

    fn b_break(&mut self, imp: &str, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let n = match args.first() {
            None => 1,
            Some(a) => match a.parse::<usize>() {
                Ok(n) if n >= 1 => n,
                _ => {
                    self.fail(&mut o, name, "loop_count", x1("arg", a.clone()), 1);
                    return o;
                }
            },
        };
        if self.loop_depth == 0 {
            self.say(&mut o, name, "not_in_loop", BTreeMap::new(), 0, true, true);
            return o;
        }
        let n = n.min(self.loop_depth);
        self.flow = if imp == "break" {
            Flow::Break(n)
        } else {
            Flow::Continue(n)
        };
        o
    }

    fn b_local(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        if self.locals.is_empty() {
            self.fail(&mut o, name, "not_in_function", BTreeMap::new(), 1);
            return o;
        }
        for a in args {
            let (n, v) = match a.split_once('=') {
                Some((n, v)) => (n.to_owned(), Some(v.to_owned())),
                None => (a.clone(), None),
            };
            if !valid_name(n.as_bytes()) {
                self.fail(&mut o, name, "invalid_identifier", x1("name", a.clone()), 1);
                continue;
            }
            let old = self.vars.get(&n).cloned();
            if let Some(frame) = self.locals.last_mut()
                && !frame.iter().any(|(k, _)| *k == n)
            {
                frame.push((n.clone(), old));
            }
            match v {
                Some(v) => self.set_var(n, v),
                None => {
                    if !self.vars.contains_key(&n) {
                        self.set_var(n, String::new());
                    }
                }
            }
        }
        o
    }

    fn b_shift(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let n = match args.first() {
            None => 1,
            Some(a) => match a.parse::<usize>() {
                Ok(n) => n,
                Err(_) => {
                    self.fail(&mut o, name, "numeric_required", x1("arg", a.clone()), 1);
                    return o;
                }
            },
        };
        if n > self.positional.len() {
            self.fail(&mut o, name, "out_of_range", x1("count", n), 1);
            return o;
        }
        self.positional.drain(..n);
        o
    }

    fn b_set(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        if args.is_empty() {
            let vars: Vec<(String, String)> = self
                .vars
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let mut vars = vars;
            vars.sort();
            for (k, v) in vars {
                let mut x = x1("name", k);
                x.insert("value", Value::from(v));
                self.say(&mut o, name, "line", x, 0, true, false);
            }
            return o;
        }
        let mut i = 0;
        while let Some(a) = args.get(i) {
            i += 1;
            if a == "--" {
                self.positional = args.get(i..).unwrap_or_default().to_vec();
                return o;
            }
            let (on, rest) = match a.as_bytes().first() {
                Some(b'-') => (true, a.get(1..).unwrap_or_default()),
                Some(b'+') => (false, a.get(1..).unwrap_or_default()),
                _ => {
                    self.positional = args.get(i - 1..).unwrap_or_default().to_vec();
                    return o;
                }
            };
            if rest == "o" {
                match args.get(i) {
                    Some(opt) => {
                        i += 1;
                        let flag = match opt.as_str() {
                            "errexit" => &mut self.opts.errexit,
                            "nounset" => &mut self.opts.nounset,
                            "xtrace" => &mut self.opts.xtrace,
                            "noglob" => &mut self.opts.noglob,
                            "pipefail" => &mut self.opts.pipefail,
                            other => {
                                let other = other.to_owned();
                                self.fail(
                                    &mut o,
                                    name,
                                    "invalid_option_name",
                                    x1("option", other),
                                    1,
                                );
                                return o;
                            }
                        };
                        *flag = on;
                    }
                    None => {
                        let mut x = BTreeMap::new();
                        for (k, v) in [
                            ("errexit", self.opts.errexit),
                            ("noglob", self.opts.noglob),
                            ("nounset", self.opts.nounset),
                            ("pipefail", self.opts.pipefail),
                            ("xtrace", self.opts.xtrace),
                        ] {
                            x.insert("option", Value::from(k));
                            x.insert("on", Value::from(v));
                            self.say(&mut o, name, "option_line", x.clone(), 0, true, false);
                        }
                        return o;
                    }
                }
                continue;
            }
            for c in rest.chars() {
                match c {
                    'e' => self.opts.errexit = on,
                    'u' => self.opts.nounset = on,
                    'x' => self.opts.xtrace = on,
                    'f' => self.opts.noglob = on,
                    // Accepted and without effect in the emulation.
                    'v' | 'n' | 'h' | 'm' | 'b' | 'C' | 'a' => {}
                    other => {
                        let mut bo = self.bad_option_outcome(name, &format!("-{other}"));
                        bo.status = self.d.status(name, "invalid_option").unwrap_or(2);
                        return bo;
                    }
                }
            }
        }
        o
    }

    fn bad_option_outcome(&self, cmd: &str, opt: &str) -> Outcome {
        let mut o = Outcome::default();
        self.fail(
            &mut o,
            cmd,
            "invalid_option",
            x1("option", opt.to_owned()),
            1,
        );
        o.missing = Some(crate::event::MissReason::UnsupportedArguments);
        o
    }

    async fn b_read(
        &mut self,
        name: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut o = Outcome::default();
        let mut raw = false;
        let mut prompt = None;
        let mut echo = true;
        let mut vars = Vec::new();
        let mut i = 0;
        while let Some(a) = args.get(i) {
            i += 1;
            match a.as_str() {
                "-r" => raw = true,
                "-s" => echo = false,
                "-p" => {
                    prompt = args.get(i).cloned();
                    i += 1;
                }
                "-t" | "-n" | "-N" | "-d" | "-u" => i += 1,
                "-rs" | "-sr" => {
                    raw = true;
                    echo = false;
                }
                "--" => {
                    vars.extend(args.get(i..).unwrap_or_default().iter().cloned());
                    break;
                }
                s if s.starts_with('-') && s.len() > 1 => return self.bad_option_outcome(name, s),
                v => vars.push(v.to_owned()),
            }
        }
        for v in &vars {
            if !valid_name(v.as_bytes()) {
                self.fail(&mut o, name, "invalid_identifier", x1("name", v.clone()), 1);
                return o;
            }
        }
        let mut stdin = stdin;
        let line = match self
            .read_line_input(&mut stdin, prompt.as_deref(), echo, out, io)
            .await
        {
            Ok(l) => l,
            Err(()) => return Outcome::status(self.status),
        };
        let Some(line) = line else {
            o.status = 1;
            for v in &vars {
                self.set_var(v.clone(), String::new());
            }
            return o;
        };
        let mut text = lossy(&line);
        if !raw {
            let mut s = String::new();
            let mut it = text.chars();
            while let Some(c) = it.next() {
                if c == '\\' {
                    if let Some(n) = it.next() {
                        s.push(n);
                    }
                } else {
                    s.push(c);
                }
            }
            text = s;
        }
        if vars.is_empty() {
            self.set_var("REPLY".into(), text);
            return o;
        }
        let ifs: Vec<char> = self
            .vars
            .get("IFS")
            .map_or_else(|| vec![' ', '\t', '\n'], |s| s.chars().collect());
        let trimmed = text.trim_matches(|c: char| ifs.contains(&c) && c.is_whitespace());
        let mut rest = trimmed;
        let n = vars.len();
        for (k, v) in vars.iter().enumerate() {
            if k + 1 == n {
                let val = rest.trim_end_matches(|c: char| ifs.contains(&c) && c.is_whitespace());
                self.set_var(v.clone(), val.to_owned());
                break;
            }
            let end = rest.find(|c: char| ifs.contains(&c)).unwrap_or(rest.len());
            let (field, tail) = rest.split_at(end);
            self.set_var(v.clone(), field.to_owned());
            rest = tail.trim_start_matches(|c: char| ifs.contains(&c) && c.is_whitespace());
            if let Some(t) = rest.strip_prefix(|c: char| ifs.contains(&c) && !c.is_whitespace()) {
                rest = t.trim_start_matches(|c: char| ifs.contains(&c) && c.is_whitespace());
            }
        }
        o
    }

    async fn b_let(&mut self, name: &str, args: &[String], out: &mut Response) -> Outcome {
        let mut o = Outcome::default();
        if args.is_empty() {
            self.fail(&mut o, name, "usage", BTreeMap::new(), 1);
            return o;
        }
        let mut last = 0;
        for a in args {
            match self.arith_eval(a, out).await {
                Some(v) => last = v,
                None => {
                    self.expand_failed = false;
                    return Outcome::status(self.status);
                }
            }
        }
        o.status = i32::from(last == 0);
        o
    }

    fn b_seq(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let mut sep = "\n".to_owned();
        let mut width = false;
        let mut nums = Vec::new();
        let mut i = 0;
        while let Some(a) = args.get(i) {
            i += 1;
            match a.as_str() {
                "-s" => {
                    sep = args.get(i).cloned().unwrap_or_default();
                    i += 1;
                }
                "-w" => width = true,
                s if s.starts_with('-') && s.parse::<f64>().is_err() => {
                    return self.bad_option_outcome(name, s);
                }
                s => nums.push(s.to_owned()),
            }
        }
        let parsed: Result<Vec<i64>, String> = nums
            .iter()
            .map(|s| s.parse::<i64>().map_err(|_| s.clone()))
            .collect();
        let v = match parsed {
            Ok(v) => v,
            Err(bad) => {
                if nums
                    .iter()
                    .any(|s| s.parse::<f64>().is_ok() && s.parse::<i64>().is_err())
                {
                    o.missing = Some(crate::event::MissReason::UnsupportedArguments);
                    return o;
                }
                self.fail(&mut o, name, "invalid_number", x1("arg", bad), 1);
                return o;
            }
        };
        let (first, step, last) = match v.as_slice() {
            [l] => (1, 1, *l),
            [f, l] => (*f, 1, *l),
            [f, s, l] => (*f, *s, *l),
            _ => {
                self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
                return o;
            }
        };
        if step == 0 {
            self.fail(&mut o, name, "zero_increment", BTreeMap::new(), 1);
            return o;
        }
        let w = if width {
            first.to_string().len().max(last.to_string().len())
        } else {
            0
        };
        let max = self.ctx.limits.max_output_bytes;
        let mut cur = first;
        let mut items = Vec::new();
        while (step > 0 && cur <= last) || (step < 0 && cur >= last) {
            items.push(format!("{cur:0>w$}"));
            if items.len() * 8 > max {
                break;
            }
            match cur.checked_add(step) {
                Some(n) => cur = n,
                None => break,
            }
        }
        if !items.is_empty() {
            o.stdout = format!("{}\n", items.join(&sep)).into_bytes();
        }
        o
    }

    fn b_expr(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let r = match args {
            [a] => Some(a.clone()),
            [a, op, b] => {
                let (ia, ib) = (a.parse::<i64>(), b.parse::<i64>());
                match (op.as_str(), ia, ib) {
                    ("+", Ok(x), Ok(y)) => Some(x.wrapping_add(y).to_string()),
                    ("-", Ok(x), Ok(y)) => Some(x.wrapping_sub(y).to_string()),
                    ("*", Ok(x), Ok(y)) => Some(x.wrapping_mul(y).to_string()),
                    ("/" | "%", Ok(_), Ok(0)) => {
                        self.fail(&mut o, name, "division_by_zero", BTreeMap::new(), 2);
                        return o;
                    }
                    ("/", Ok(x), Ok(y)) => Some(x.wrapping_div(y).to_string()),
                    ("%", Ok(x), Ok(y)) => Some(x.wrapping_rem(y).to_string()),
                    ("+" | "-" | "*" | "/" | "%", _, _) => {
                        self.fail(&mut o, name, "non_integer", BTreeMap::new(), 2);
                        return o;
                    }
                    (c @ ("=" | "!=" | "<" | "<=" | ">" | ">="), x, y) => {
                        let ord = match (x, y) {
                            (Ok(x), Ok(y)) => x.cmp(&y),
                            _ => a.cmp(b),
                        };
                        let t = match c {
                            "=" => ord.is_eq(),
                            "!=" => !ord.is_eq(),
                            "<" => ord.is_lt(),
                            "<=" => ord.is_le(),
                            ">" => ord.is_gt(),
                            _ => ord.is_ge(),
                        };
                        Some(i32::from(t).to_string())
                    }
                    ("|", _, _) => Some(if a.is_empty() || a == "0" {
                        b.clone()
                    } else {
                        a.clone()
                    }),
                    ("&", _, _) => Some(if a.is_empty() || a == "0" || b.is_empty() || b == "0" {
                        "0".into()
                    } else {
                        a.clone()
                    }),
                    _ => None,
                }
            }
            [k, s] if k == "length" => Some(s.chars().count().to_string()),
            _ => None,
        };
        match r {
            Some(v) => {
                o.status = i32::from(v.is_empty() || v == "0");
                o.stdout = format!("{v}\n").into_bytes();
            }
            None => o.missing = Some(crate::event::MissReason::UnsupportedArguments),
        }
        o
    }

    // -----------------------------------------------------------------------------------
    // test / [
    // -----------------------------------------------------------------------------------

    fn b_test(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let mut a: Vec<&str> = args.iter().map(String::as_str).collect();
        if name == "[" {
            if a.last() != Some(&"]") {
                self.fail(&mut o, name, "missing_bracket", BTreeMap::new(), 2);
                return o;
            }
            a.pop();
        }
        match self.test_expr(name, &a, &mut o, 0) {
            Some(true) => o.status = 0,
            Some(false) => o.status = 1,
            None => {
                if o.status == 0 {
                    o.status = 2;
                }
            }
        }
        o
    }

    fn test_int(&self, name: &str, s: &str, o: &mut Outcome) -> Option<i64> {
        match s.trim().parse::<i64>() {
            Ok(v) => Some(v),
            Err(_) => {
                self.fail(o, name, "integer_expected", x1("arg", s.to_owned()), 2);
                None
            }
        }
    }

    fn test_unary(&mut self, op: &str, arg: &str) -> Option<bool> {
        let meta = |s: &Self, follow: bool| {
            s.path(arg).ok().and_then(|p| {
                if follow {
                    s.fs.stat(&p).ok()
                } else {
                    s.fs.lstat(&p).ok()
                }
            })
        };
        Some(match op {
            "-n" => !arg.is_empty(),
            "-z" => arg.is_empty(),
            "-e" | "-a" => meta(self, true).is_some(),
            "-f" => meta(self, true).is_some_and(|m| m.kind == FileKind::File),
            "-d" => meta(self, true).is_some_and(|m| m.kind == FileKind::Dir),
            "-h" | "-L" => meta(self, false).is_some_and(|m| m.kind == FileKind::Symlink),
            "-p" => meta(self, true).is_some_and(|m| m.kind == FileKind::Fifo),
            "-S" => meta(self, true).is_some_and(|m| m.kind == FileKind::Socket),
            "-b" => meta(self, true).is_some_and(|m| m.kind == FileKind::BlockDevice),
            "-c" => meta(self, true).is_some_and(|m| m.kind == FileKind::CharDevice),
            "-s" => meta(self, true).is_some_and(|m| m.size > 0),
            "-r" => meta(self, true).is_some_and(|m| self.can(&m, 4)),
            "-w" => meta(self, true).is_some_and(|m| self.can(&m, 2)),
            "-x" => meta(self, true).is_some_and(|m| self.can(&m, 1)),
            "-u" => meta(self, true).is_some_and(|m| m.mode & 0o4000 != 0),
            "-g" => meta(self, true).is_some_and(|m| m.mode & 0o2000 != 0),
            "-k" => meta(self, true).is_some_and(|m| m.mode & 0o1000 != 0),
            "-O" => meta(self, true).is_some_and(|m| m.uid == self.user.uid),
            "-G" => meta(self, true).is_some_and(|m| m.gid == self.user.gid),
            "-t" => self.tty && arg.trim() != "",
            _ => return None,
        })
    }

    fn test_binary(
        &self,
        name: &str,
        l: &str,
        op: &str,
        r: &str,
        o: &mut Outcome,
    ) -> Option<Option<bool>> {
        let ints = |o: &mut Outcome| Some((self.test_int(name, l, o)?, self.test_int(name, r, o)?));
        Some(match op {
            "=" | "==" => Some(l == r),
            "!=" => Some(l != r),
            "<" => Some(l < r),
            ">" => Some(l > r),
            "-eq" => ints(o).map(|(a, b)| a == b),
            "-ne" => ints(o).map(|(a, b)| a != b),
            "-lt" => ints(o).map(|(a, b)| a < b),
            "-le" => ints(o).map(|(a, b)| a <= b),
            "-gt" => ints(o).map(|(a, b)| a > b),
            "-ge" => ints(o).map(|(a, b)| a >= b),
            "-nt" | "-ot" | "-ef" => {
                let m = |s: &str| self.path(s).ok().and_then(|p| self.fs.stat(&p).ok());
                let (a, b) = (m(l), m(r));
                Some(match op {
                    "-nt" => match (a, b) {
                        (Some(a), Some(b)) => a.mtime > b.mtime,
                        (Some(_), None) => true,
                        _ => false,
                    },
                    "-ot" => match (a, b) {
                        (Some(a), Some(b)) => a.mtime < b.mtime,
                        (None, Some(_)) => true,
                        _ => false,
                    },
                    _ => match (a, b) {
                        (Some(a), Some(b)) => a.inode == b.inode,
                        _ => false,
                    },
                })
            }
            _ => return None,
        })
    }

    /// POSIX `test` by number of arguments, with `-a`/`-o`/`!`/parentheses beyond four.
    fn test_expr(&mut self, name: &str, a: &[&str], o: &mut Outcome, depth: usize) -> Option<bool> {
        if depth > 32 {
            self.fail(o, name, "too_many_arguments", BTreeMap::new(), 2);
            return None;
        }
        match a {
            [] => Some(false),
            [s] => Some(!s.is_empty()),
            ["!", s] => Some(s.is_empty()),
            [op, s] => match self.test_unary(op, s) {
                Some(v) => Some(v),
                None => {
                    self.fail(o, name, "unary_expected", x1("op", (*op).to_owned()), 2);
                    None
                }
            },
            ["!", rest @ ..] if rest.len() <= 3 => {
                self.test_expr(name, rest, o, depth + 1).map(|v| !v)
            }
            ["(", inner @ .., ")"] if inner.len() <= 2 => self.test_expr(name, inner, o, depth + 1),
            [l, op, r] => {
                if *op == "-a" || *op == "-o" {
                    let (x, y) = (!l.is_empty(), !r.is_empty());
                    return Some(if *op == "-a" { x && y } else { x || y });
                }
                match self.test_binary(name, l, op, r, o) {
                    Some(v) => v,
                    None => {
                        self.fail(o, name, "binary_expected", x1("op", (*op).to_owned()), 2);
                        None
                    }
                }
            }
            _ => {
                // Split at the loosest `-o`, then `-a`.
                for sep in ["-o", "-a"] {
                    if let Some(k) = a.iter().rposition(|s| *s == sep)
                        && k > 0
                        && k + 1 < a.len()
                    {
                        let l =
                            self.test_expr(name, a.get(..k).unwrap_or_default(), o, depth + 1)?;
                        let r =
                            self.test_expr(name, a.get(k + 1..).unwrap_or_default(), o, depth + 1)?;
                        return Some(if sep == "-o" { l || r } else { l && r });
                    }
                }
                if let ["!", rest @ ..] = a {
                    return self.test_expr(name, rest, o, depth + 1).map(|v| !v);
                }
                if let ["(", inner @ .., ")"] = a {
                    return self.test_expr(name, inner, o, depth + 1);
                }
                self.fail(o, name, "too_many_arguments", BTreeMap::new(), 2);
                None
            }
        }
    }
}

/// Whether `imp` is one of the language built-ins of this module.
pub(super) fn is_language_builtin(imp: &str) -> bool {
    matches!(
        imp,
        "test"
            | "read"
            | "local"
            | "return"
            | "shift"
            | "set"
            | "break"
            | "continue"
            | "eval"
            | "let"
            | "jobs"
            | "wait"
            | "seq"
            | "expr"
    )
}

/// Whether a stdin-reading built-in invoked with `args` has no file operand (or `-`).
pub(super) fn reads_stdin(imp: &str, args: &[String]) -> bool {
    let with_value = match imp {
        "head" | "tail" => "nc",
        "grep" => "eABCmf",
        "sort" => "ktoS",
        "cut" => "dfcb",
        "awk" => "Fvf",
        "uniq" => "fsw",
        "base64" => "w",
        "tr" => return true,
        "cat" | "wc" | "sh" => "",
        _ => return false,
    };
    let mut operands = Vec::new();
    let mut has_e = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            operands.extend(it.by_ref().cloned());
            break;
        }
        if a.len() > 1 && a.starts_with('-') && !a.starts_with("--") {
            if imp == "sh" && a.contains('c') {
                return false;
            }
            if imp == "grep" && (a.contains('r') || a.contains('R')) {
                return false;
            }
            let flags = a.get(1..).unwrap_or_default();
            if flags.contains('e') && imp == "grep" {
                has_e = true;
            }
            if let Some(last) = flags.chars().last()
                && with_value.contains(last)
                && flags.len() == 1
            {
                it.next();
            }
            continue;
        }
        if a.starts_with("--") {
            if imp == "grep" && a.starts_with("--recursive") {
                return false;
            }
            continue;
        }
        operands.push(a.clone());
    }
    let skip = match imp {
        "grep" if !has_e => 1,
        "awk" => 1,
        _ => 0,
    };
    let files = operands.get(skip..).unwrap_or_default();
    files.is_empty() || files.iter().any(|f| f == "-")
}
