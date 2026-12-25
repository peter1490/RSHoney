//! Compound commands, functions, background jobs, and the built-ins that belong to the
//! language (`test`, `[[`, `read`, `return`, `shift`, `set`, `break`, `continue`, `eval`,
//! `let`, `jobs`, `wait`, `seq`, `expr`; what acts on the shell's state is in `scope.rs`).
//!
//! Every loop iteration spends the line's command budget, nesting is bounded by
//! `max_call_depth`, and every message is a dialect text.

use super::fs::ShellFs as _;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use minijinja::value::Value;
use rsh_base::BoxFuture;
use serde_json::Value as Json;

use super::engine::{Dest, Flow, Job, Outcome, Routing, ShellEngine};
use super::expand::list_cost;
use super::fs::FileKind;
use super::input::Want;
use super::input::is_stdin_path;
use super::octets;
use super::stack;
use super::syntax::{
    self, AndOr, Assign, CaseEnd, Compound, Cond, ParseLimits, Pipeline, SimpleCmd, Word,
    valid_name,
};
use super::text;
use super::vars::Key;
use crate::engine::{InputLine, Interaction, Response, Stream};
use crate::event::ShellEvent;

fn x1(k: &'static str, v: impl Into<Value>) -> BTreeMap<&'static str, Value> {
    let mut m = BTreeMap::new();
    m.insert(k, v.into());
    m
}

/// The value holding the bytes an expansion or a command line gave.
fn value_of(b: &[u8]) -> String {
    octets::decode(b)
}

/// What a body runs.
#[derive(Clone, Copy)]
enum Target<'a> {
    Compound(&'a Compound),
    Cmd(&'a SimpleCmd),
}

/// What compiling a regular expression and running it once costs.
fn regex_work(pattern: &str, subject: usize) -> u64 {
    (pattern.len() as u64)
        .saturating_mul(32)
        .saturating_add(subject as u64 / 8)
        .saturating_add(2048)
        .saturating_add(text::match_cost(pattern, subject))
}

/// The text of an and-or list for job reports.
fn and_or_text(ao: &AndOr) -> String {
    fn pipe(p: &Pipeline) -> String {
        let cmds: Vec<String> = p
            .cmds
            .iter()
            .map(|c| {
                let mut w: Vec<String> = c.assigns.iter().map(Assign::display).collect();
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

/// The mark of the job at `k` of `total`: the current one, the one before it, or neither.
fn job_mark(k: usize, total: usize) -> &'static str {
    if k + 1 == total {
        "+"
    } else if k + 2 == total {
        "-"
    } else {
        " "
    }
}

/// The part of a line's remaining commands (one in so many) a background job may run.
const JOB_SHARE: usize = 8;

/// `word` as bash's `set -x` shows it: in single quotes when a character of it would
/// otherwise mean something.
pub(super) fn traced_word(word: &[u8]) -> String {
    let text = value_of(word);
    let special = |c: char| " \t\n'\"\\|&;()<>!{}*[]?^$`".contains(c);
    if !text.is_empty() && !text.starts_with(['#', '~']) && !text.contains(special) {
        return text;
    }
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// Where `read` stops.
#[derive(Clone, Copy)]
struct Cut {
    /// The byte that ends the input, or none (`-N`).
    delim: Option<u8>,
    /// How many bytes at most (`-n`, `-N`).
    max: usize,
}

impl Cut {
    const LINE: Cut = Cut {
        delim: Some(b'\n'),
        max: usize::MAX,
    };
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
        self.ctx.meter.give_turn().await;
        if let Compound::Function { name, body } = c {
            return self.define_function(name, body, out).await;
        }
        let mark = self.proc_subs.len();
        let r = match Box::pin(self.redirections(&cmd.redirs, stdin, out, io)).await {
            Ok(routing) => {
                if Box::pin(self.enter_call(out)).await {
                    let r =
                        Box::pin(self.with_routing(routing, last, Target::Compound(c), out, io))
                            .await;
                    self.call_depth -= 1;
                    r
                } else {
                    (Vec::new(), self.status)
                }
            }
            Err(o) => Box::pin(self.finish_error(o, &[], out)).await,
        };
        Box::pin(self.close_proc_subs(mark, out, io)).await;
        r
    }

    /// Counts one level of run-time nesting; false (reported) past the limit.
    async fn enter_call(&mut self, out: &mut Response) -> bool {
        if self.call_depth >= self.ctx.limits.max_call_depth {
            self.refuse_nesting(out).await;
            return false;
        }
        if self.nested_too_deep(out).await {
            return false;
        }
        self.call_depth += 1;
        true
    }

    /// Whether the stack this execution may use is gone (reported).
    pub(super) async fn nested_too_deep(&mut self, out: &mut Response) -> bool {
        let deep = stack::used() > self.ctx.limits.max_stack_bytes;
        if deep {
            self.refuse_nesting(out).await;
        }
        deep
    }

    /// A script or `eval` nested past `max_nesting`: reported, and the command fails with
    /// the dialect's text. The shell itself goes on.
    pub(super) fn nesting_refused(&mut self, what: &str) -> Outcome {
        self.ctx.emit(ShellEvent::Anomaly {
            kind: "nesting_limit".into(),
            detail: what.to_owned(),
        });
        let shell = self.d.dialect.shell_name.clone();
        let mut o = Outcome::default();
        let x = x1("limit", self.ctx.limits.max_nesting);
        self.fail(&mut o, &shell, "nesting_limit", x, 2);
        o
    }

    async fn refuse_nesting(&mut self, out: &mut Response) {
        {
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "nesting_limit".into(),
                detail: "compound commands and functions".into(),
            });
            let x = x1("limit", self.ctx.limits.max_call_depth);
            self.expansion_error("nesting_limit", x, out).await;
            self.expand_failed = false;
        }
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
        let saved = self.apply_fds(std::mem::take(&mut routing.fds), routing.d1, routing.d2);
        let stack = self.stdin_stack.len();
        let reading = routing.stdin_fd.filter(|n| self.push_fd_input(*n));
        let pushed = match routing.stdin.take() {
            Some(d) => {
                self.stdin_stack.push((Arc::new(d), 0));
                true
            }
            None => false,
        };
        let piped = if direct {
            self.exec_target(target, out, io).await;
            Vec::new()
        } else {
            let mut sub = Response::default();
            // What is captured here goes through `route`, where `exec`'s streams apply.
            let redirect = self.redirect.take();
            self.capture += 1;
            self.exec_target(target, &mut sub, io).await;
            self.capture -= 1;
            self.redirect = redirect;
            out.degrade_to(sub.source);
            self.note_cut(&sub);
            let delay = sub.total_delay_ms();
            if delay > 0 {
                out.push(Stream::Stdout, b"", delay, self.ctx.limits.max_output_bytes);
            }
            let (piped, failed) = self.route(sub.stdout(), sub.stderr(), &routing, out);
            if failed && self.status == 0 {
                self.status = 1;
            }
            piped
        };
        if let Some(n) = reading {
            self.pop_fd_input(n, stack);
        } else if pushed {
            // `exec <file` inside may have added to the stack as well.
            self.stdin_stack.truncate(stack);
        }
        self.restore_fds(saved);
        self.flush_escaped(out);
        (piped, self.status)
    }

    async fn exec_target(&mut self, t: Target<'_>, out: &mut Response, io: &mut dyn Interaction) {
        match t {
            Target::Compound(c) => self.exec_compound(c, out, io).await,
            Target::Cmd(c) => {
                let to_tty = self.tty && self.capture == 0;
                let (o, _) = self.run_command(c, None, true, to_tty, out, io).await;
                self.emit_out(out, &o);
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
            Flow::None => {
                // A job that has waited this long is still running when the line ends.
                if self.bg_depth > 0 && self.bg_delay >= self.ctx.limits.max_line_delay_ms {
                    self.budget = 0;
                }
                !self.stopped()
            }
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
                    let scope = self.enter_subshell();
                    self.depth += 1;
                    self.run_script(s, out, io).await;
                    self.depth -= 1;
                    self.leave_subshell(scope, out, io).await;
                }
                Compound::Cond(c) => match self.eval_cond(c, out, io).await {
                    Some(v) => self.status = i32::from(!v),
                    None => self.expand_failed = false,
                },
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
                        None => {
                            if !self.ctx.meter.build(list_cost(&self.positional)) {
                                return;
                            }
                            self.positional.clone()
                        }
                        Some(ws) => self
                            .expand_words(ws, out, io)
                            .await
                            .iter()
                            .map(|b| value_of(b))
                            .collect(),
                    };
                    if self.expand_failed {
                        self.expand_failed = false;
                        return;
                    }
                    self.status = 0;
                    self.loop_depth += 1;
                    let header = self.compound_trace().then(|| {
                        let quoted: Vec<String> =
                            items.iter().map(|w| traced_word(w.as_bytes())).collect();
                        format!("for {var} in {}", quoted.join(" "))
                    });
                    // bash shows the head again on every round; past what a response can
                    // hold there is nothing left to show it in.
                    let mut shown = 0usize;
                    for item in items {
                        if self.stopped() || !self.spend() {
                            break;
                        }
                        if let Some(h) = &header
                            && shown < self.ctx.limits.max_output_bytes
                        {
                            shown = shown.saturating_add(h.len());
                            self.xtrace(&[], &[octets::encode(h).into_owned()], out);
                        }
                        self.set_var(var.clone(), item);
                        let shell = self.d.dialect.shell_name.clone();
                        if Box::pin(self.refused(Some(&shell), out)).await.is_some() {
                            break;
                        }
                        self.run_script(body, out, io).await;
                        if !self.loop_continues() {
                            break;
                        }
                    }
                    self.loop_depth -= 1;
                }
                Compound::Select { var, words, body } => {
                    self.run_select(var, words.as_deref(), body, out, io).await;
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
                    if self.compound_trace() {
                        let header = format!("case {} in", traced_word(&v));
                        self.xtrace(&[], &[octets::encode(&header).into_owned()], out);
                    }
                    let mut fall = false;
                    for arm in arms {
                        if self.stopped() {
                            return;
                        }
                        let mut hit = fall;
                        if !hit {
                            for p in &arm.patterns {
                                let (pat, active) = self.expand_pattern(p, out, io).await;
                                if super::engine::fnmatch_metered(
                                    &pat,
                                    &active,
                                    &v,
                                    &self.ctx.meter,
                                ) {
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
                Compound::Arith(w) => {
                    if self.compound_trace() {
                        let mut shown = b"(( ".to_vec();
                        shown.extend_from_slice(&w.raw);
                        shown.extend_from_slice(b" ))");
                        self.xtrace(&[], &[shown], out);
                    }
                    match self.arith_word(w, out, io).await {
                        Some(v) => self.status = i32::from(v == 0),
                        None => {
                            self.expand_failed = false;
                        }
                    }
                }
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
        if !Box::pin(self.enter_call(out)).await {
            return (Vec::new(), self.status);
        }
        let args: Vec<String> = argv.iter().skip(1).map(|a| value_of(a)).collect();
        let args = self.bounded_args(args);
        let saved_pos = std::mem::replace(&mut self.positional, args);
        self.locals.push(Vec::new());
        self.func_depth += 1;
        let r =
            Box::pin(self.with_routing(routing, last, Target::Cmd(body.as_ref()), out, io)).await;
        self.func_depth -= 1;
        if let Some(frame) = self.locals.pop() {
            self.restore_variables(frame);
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
        // A job gets a share of what the line may still run: one that never ends must not
        // take the commands after it with it.
        let whole = self.budget;
        let share = (whole / JOB_SHARE).max(1).min(whole);
        self.budget = share;
        let scope = self.enter_subshell();
        Box::pin(self.run_and_or(ao, out, io)).await;
        let status = self.status;
        let endless = self.budget == 0;
        Box::pin(self.leave_subshell(scope, out, io)).await;
        self.budget = whole.saturating_sub(share.saturating_sub(self.budget));
        let mut delay = std::mem::replace(&mut self.bg_delay, saved_delay);
        if endless {
            delay = u64::MAX;
        }
        self.bg_depth -= 1;
        if top {
            self.jobs.push(Job {
                n,
                pid,
                text: and_or_text(ao),
                done_at: now.saturating_add(delay),
                status,
                killed: false,
                killed_line: 0,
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
        self.emit_err(out, &o.stderr);
        self.emit_out(out, &o.stdout);
    }

    /// Job-completion notices at the end of an interactive line.
    pub(super) async fn report_jobs(&mut self, out: &mut Response) {
        if !self.d.dialect.grammar.background_jobs || self.jobs.is_empty() {
            return;
        }
        let now = self.now_ms();
        let line = self.line_number();
        let interactive = self.interactive;
        let total = self.jobs.len();
        let marked: Vec<(Job, &str)> = self
            .jobs
            .iter()
            .enumerate()
            .map(|(k, j)| (j.clone(), job_mark(k, total)))
            .collect();
        // Some shells tell of a job killed by this line only after the next one, and `jobs`
        // on that next line lists it (option `jobs.killed_told_later`).
        let later = self
            .d
            .option("jobs", "killed_told_later")
            .and_then(serde_json::Value::as_bool)
            == Some(true);
        let (mut done, running): (Vec<_>, Vec<_>) = marked.into_iter().partition(|(j, _)| {
            j.done_at <= now && !(later && interactive && j.killed && j.killed_line == line)
        });
        self.jobs = running.into_iter().map(|(j, _)| j).collect();
        if !interactive {
            return;
        }
        let shell = self.d.dialect.shell_name.clone();
        let newest_first = self.newest_job_first();
        if newest_first {
            done.reverse();
        }
        for (j, mark) in &done {
            // Where the newest is told first, each is the current job when it is told.
            let mark = if newest_first { "+" } else { *mark };
            let mut x = x1("n", j.n);
            x.insert("pid", Value::from(j.pid));
            x.insert("command", Value::from(j.text.clone()));
            x.insert("status", Value::from(j.status));
            x.insert("mark", Value::from(mark));
            let key = if j.killed { "job_killed" } else { "job_done" };
            self.notice(&shell, key, x, out).await;
        }
    }

    /// Whether this shell lists the newest job first (option `jobs.newest_first`).
    fn newest_job_first(&self) -> bool {
        self.d
            .option("jobs", "newest_first")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
    }

    fn b_jobs(&mut self, name: &str) -> Outcome {
        let mut o = Outcome::default();
        let now = self.now_ms();
        let total = self.jobs.len();
        let mut jobs: Vec<(Job, &str)> = self
            .jobs
            .iter()
            .enumerate()
            .map(|(k, j)| (j.clone(), job_mark(k, total)))
            .collect();
        if self.newest_job_first() {
            jobs.reverse();
        }
        for (j, mark) in &jobs {
            let mark = *mark;
            let mut x = x1("n", j.n);
            x.insert("pid", Value::from(j.pid));
            x.insert("command", Value::from(j.text.clone()));
            x.insert("status", Value::from(j.status));
            x.insert("mark", Value::from(mark));
            x.insert("running", Value::from(j.done_at > now));
            x.insert("killed", Value::from(j.killed));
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
                        if let Ok(pid) = a.parse::<u64>()
                            && self.d.text(name, "not_child").is_some()
                        {
                            self.fail(&mut o, name, "not_child", x1("pid", pid), 127);
                        } else {
                            self.fail(&mut o, name, "no_such_job", x1("job", a.clone()), 127);
                        }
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
    /// the input of the enclosing compound, else what the client sends (`exec`), else lines
    /// typed at the terminal until end of input. `Err` when interrupted. `stream` writes
    /// what is read as `cat` does; `want` is how much of the client's input the command
    /// reads.
    pub(super) async fn inherited_stdin(
        &mut self,
        stream: bool,
        want: Want,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Result<Option<Vec<u8>>, ()> {
        if let Some((data, pos)) = self.stdin_stack.last_mut() {
            let rest = data.get(*pos..).unwrap_or_default();
            if !self.ctx.meter.build(rest.len()) {
                return Err(());
            }
            let rest = rest.to_vec();
            *pos = data.len();
            return Ok(Some(rest));
        }
        if self.input_open() {
            if self.flush_out(out, io).await {
                return Err(());
            }
            if !stream {
                return Ok(Some(self.take_input(want, io).await));
            }
            // As it arrives, a block at a time.
            while let Some(block) = self.next_block(io).await {
                // Past the output budget nothing more is read.
                let max = self.output_bound();
                if self.gathers() && !self.hold(block.len().min(max)) {
                    break;
                }
                let room = out.push(Stream::Stdout, &block, 0, max);
                if self.flush_out(out, io).await {
                    return Err(());
                }
                if !room {
                    break;
                }
            }
            return Ok(Some(Vec::new()));
        }
        if self.capture > 0 || self.bg_depth > 0 || !self.reads_terminal() {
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
                        let max = self.output_bound();
                        out.push(Stream::Stdout, &l, 0, max);
                        if self.flush_out(out, io).await {
                            return Err(());
                        }
                    }
                    let room = max
                        .saturating_add(1)
                        .saturating_sub(data.len())
                        .min(l.len());
                    if !self.hold(room) {
                        break;
                    }
                    data.extend_from_slice(l.get(..room).unwrap_or_default());
                    // One byte over says that this is not all there was.
                    if data.len() > max {
                        break;
                    }
                }
                InputLine::Eof => {
                    self.after_terminal_end(io);
                    break;
                }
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
        cut: Cut,
        prompt: Option<&str>,
        echo: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Result<Option<(Vec<u8>, bool)>, ()> {
        let take_line = |data: &[u8], pos: &mut usize| -> Option<(Vec<u8>, bool)> {
            let rest = data.get(*pos..)?;
            if rest.is_empty() {
                return None;
            }
            let window = rest.get(..rest.len().min(cut.max)).unwrap_or_default();
            let n = cut.delim.and_then(|d| window.iter().position(|c| *c == d));
            let line = window
                .get(..n.unwrap_or(window.len()))
                .unwrap_or_default()
                .to_vec();
            *pos += n.map_or(window.len(), |k| k + 1);
            Some((line, n.is_some() || window.len() == cut.max))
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
        if self.input_open() {
            if self.flush_out(out, io).await {
                return Err(());
            }
            // Lines are joined until the delimiter; what follows it in its line is lost.
            let mut got: Vec<u8> = Vec::new();
            loop {
                let Some((line, terminated)) = self.next_line(io).await else {
                    return Ok((!got.is_empty()).then_some((got, false)));
                };
                got.extend_from_slice(&line);
                if terminated {
                    got.push(b'\n');
                }
                let found = cut.delim.and_then(|d| got.iter().position(|c| *c == d));
                if let Some(k) = found.filter(|k| *k <= cut.max) {
                    got.truncate(k);
                    return Ok(Some((got, true)));
                }
                if got.len() >= cut.max {
                    got.truncate(cut.max);
                    return Ok(Some((got, true)));
                }
                if !terminated
                    || got.len() > self.ctx.limits.max_variable_bytes
                    || !self.ctx.meter.work(line.len() as u64)
                {
                    return Ok(Some((got, false)));
                }
            }
        }
        if self.capture > 0 || self.bg_depth > 0 || !self.reads_terminal() {
            return Ok(None);
        }
        if self.flush_out(out, io).await {
            return Err(());
        }
        let p = prompt
            .map(|p| octets::encode(p).into_owned())
            .unwrap_or_default();
        match io.read_input(p, echo).await {
            InputLine::Line(mut l) => {
                if let Some(d) = cut.delim.filter(|d| *d != b'\n')
                    && let Some(k) = l.iter().position(|c| *c == d)
                {
                    l.truncate(k);
                }
                l.truncate(cut.max);
                Ok(Some((l, true)))
            }
            InputLine::Eof => {
                self.after_terminal_end(io);
                Ok(None)
            }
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
            "getopts" => self.b_getopts(name, args),
            "mapfile" | "readarray" => self.b_mapfile(name, args, stdin, out, io).await,
            "local" => self.b_declare(name, args, true),
            "declare" => self.b_declare(name, args, false),
            "readonly" => self.b_readonly(name, args),
            "unset" => self.b_unset(args, out).await,
            "trap" => self.b_trap(name, args),
            "kill" => self.b_kill(name, args, out, io).await,
            "fg" | "bg" => self.b_fg_bg(imp, name, args),
            "return" => self.b_return(name, args),
            "shift" => self.b_shift(name, args),
            "set" => self.b_set(name, args),
            "break" | "continue" => self.b_break(imp, name, args),
            "eval" => {
                let src = args.join(" ");
                self.trace_depth += 1;
                let o = self.interpret_same(&octets::encode(&src), out, io).await;
                self.trace_depth -= 1;
                o
            }
            "let" => self.b_let(name, args, out).await,
            "jobs" => self.b_jobs(name),
            "pushd" | "popd" | "dirs" => self.b_dirs(imp, name, args),
            "hash" => self.b_hash(name, args),
            "disown" => self.b_disown(name, args),
            "suspend" => self.b_suspend(name),
            "caller" => self.b_caller(args),
            "compgen" => self.b_compgen(name, args),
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
            return self.nesting_refused("eval");
        }
        if !self.ctx.meter.work(64 + src.len() as u64) {
            return o;
        }
        let parsed = syntax::parse_program(
            src,
            ParseLimits {
                max_tokens: self.ctx.limits.max_tokens.saturating_mul(8),
                max_commands: self.ctx.limits.max_script_commands,
            },
            &self.parse_options(),
        );
        self.depth += 1;
        if self.direct {
            if let Some(e) = self.run_parsed(&parsed, src, out, io).await {
                self.status = e.status;
                self.emit_out(out, &e.stdout);
                self.emit_err(out, &e.stderr);
            }
        } else {
            // Its output is redirected or piped as a whole.
            let mut sub = Response::default();
            let redirect = self.redirect.take();
            self.capture += 1;
            if let Some(e) = self.run_parsed(&parsed, src, &mut sub, io).await {
                self.status = e.status;
                self.emit_out(&mut sub, &e.stdout);
                self.emit_err(&mut sub, &e.stderr);
            }
            self.capture -= 1;
            self.redirect = redirect;
            out.degrade_to(sub.source);
            self.note_cut(&sub);
            o.stdout = sub.stdout();
            o.stderr = sub.stderr();
            o.delay_ms = sub.total_delay_ms();
        }
        self.depth -= 1;
        o.status = self.status;
        o
    }

    fn b_return(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::status(self.status);
        // In the shells of POSIX, `return` outside a function ends the shell.
        let leaves = self.d.option(name, "exits_shell").and_then(Json::as_bool) == Some(true);
        if self.func_depth == 0 && self.depth == 0 && !leaves {
            let key = self.text_key(name, "outside", "not_in_function");
            self.fail(&mut o, name, key, BTreeMap::new(), 1);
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
        if self.func_depth == 0 && self.depth == 0 {
            self.logout = true;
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
            let key = self.text_key(name, "outside", "not_in_loop");
            self.say(&mut o, name, key, x1("cmd", imp.to_owned()), 0, true, true);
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

    /// A special built-in that fails ends a script of a POSIX shell (option `<name>.fatal`).
    pub(super) fn special_failed(&mut self, name: &str) {
        let fatal = self.d.option(name, "fatal").and_then(Json::as_bool) == Some(true);
        if fatal && !self.interactive {
            self.logout = true;
        }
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
            let key = self.text_key(name, "count", "out_of_range");
            self.fail(&mut o, name, key, x1("count", n), 1);
            self.special_failed(name);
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
                .scalars()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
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
                self.positional = self.bounded_args(args.get(i..).unwrap_or_default().to_vec());
                return o;
            }
            let (on, rest) = match a.as_bytes().first() {
                Some(b'-') => (true, a.get(1..).unwrap_or_default()),
                Some(b'+') => (false, a.get(1..).unwrap_or_default()),
                _ => {
                    self.positional =
                        self.bounded_args(args.get(i - 1..).unwrap_or_default().to_vec());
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
                            // Names the shell knows whose option changes nothing here.
                            other
                                if self
                                    .d
                                    .option(name, "ignored_names")
                                    .and_then(Json::as_array)
                                    .is_some_and(|l| {
                                        l.iter().any(|n| n.as_str() == Some(other))
                                    }) =>
                            {
                                continue;
                            }
                            other => {
                                let other = other.to_owned();
                                let mut x = x1("option", other);
                                x.insert("sign", Value::from(if on { "-" } else { "+" }));
                                self.fail(&mut o, name, "invalid_option_name", x, 1);
                                self.special_failed(name);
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

    /// `read [-r] [-s] [-p prompt] [-a array] [name…]`, splitting as POSIX does.
    async fn b_read(
        &mut self,
        name: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut o = Outcome::default();
        let arrays = self.d.dialect.grammar.arrays;
        let mut raw = false;
        let mut prompt = None;
        let mut echo = true;
        let mut array = None;
        let mut vars: Vec<String> = Vec::new();
        let mut from_fd = None;
        let mut cut = Cut::LINE;
        let known = self.opt_str(name, "flags");
        let has = |c: char| known.as_deref().is_none_or(|f| f.contains(c));
        let mut i = 0;
        while let Some(a) = args.get(i) {
            i += 1;
            if a == "--" {
                vars.extend(args.get(i..).unwrap_or_default().iter().cloned());
                break;
            }
            let cluster = a.strip_prefix('-').filter(|c| !c.is_empty());
            let Some(cluster) = cluster.filter(|_| vars.is_empty()) else {
                vars.push(a.clone());
                continue;
            };
            for (k, c) in cluster.char_indices() {
                if !has(c) || !"rsepautnNdi".contains(c) || (c == 'a' && !arrays) {
                    return self.bad_option_outcome(name, &format!("-{c}"));
                }
                match c {
                    'r' => raw = true,
                    's' => echo = false,
                    'e' => {}
                    _ => {
                        // The rest of the word is the value, else the next word.
                        let rest = cluster.get(k + 1..).unwrap_or_default();
                        let v = if rest.is_empty() {
                            i += 1;
                            args.get(i - 1).cloned()
                        } else {
                            Some(rest.to_owned())
                        };
                        let Some(v) = v else {
                            return self.bad_option_outcome(name, &format!("-{c}"));
                        };
                        match c {
                            'p' => prompt = Some(v),
                            'a' => array = Some(v),
                            'u' => from_fd = v.parse::<u8>().ok(),
                            'd' => cut.delim = Some(v.bytes().next().unwrap_or(0)),
                            'n' | 'N' => match v.parse::<usize>() {
                                Ok(n) => {
                                    cut.max = n.min(self.ctx.limits.max_variable_bytes);
                                    if c == 'N' {
                                        cut.delim = None;
                                    }
                                }
                                Err(_) => return self.bad_option_outcome(name, &format!("-{c}")),
                            },
                            _ => {}
                        }
                        break;
                    }
                }
            }
        }
        for v in vars.iter().chain(array.iter()) {
            if !valid_name(v.as_bytes()) {
                self.fail(&mut o, name, "invalid_identifier", x1("name", v.clone()), 1);
                return o;
            }
        }
        // `-u n`: the line comes from descriptor `n`.
        let depth = self.stdin_stack.len();
        let mut stdin = stdin;
        let reading = match from_fd {
            Some(n) if n > 2 => {
                if !self.push_fd_input(n) {
                    let mut x = BTreeMap::new();
                    x.insert("fd", Value::from(n));
                    let shell = self.d.dialect.shell_name.clone();
                    self.fail(&mut o, &shell, "bad_descriptor", x, 1);
                    return o;
                }
                stdin = None;
                Some(n)
            }
            _ => None,
        };
        // One logical line, with the characters a backslash took out of splitting marked.
        let mut chars: Vec<(char, bool)> = Vec::new();
        let complete = loop {
            let line = match self
                .read_line_input(&mut stdin, cut, prompt.as_deref(), echo, out, io)
                .await
            {
                Ok(l) => l,
                Err(()) => {
                    if let Some(n) = reading {
                        self.pop_fd_input(n, depth);
                    }
                    return Outcome::status(self.status);
                }
            };
            let Some((line, terminated)) = line else {
                break false;
            };
            // Every character is kept with its mark, then joined again into fields.
            if !self.ctx.meter.work(line.len() as u64)
                || !self.ctx.meter.build(line.len().saturating_mul(8))
            {
                break false;
            }
            // What `-n` still allows after this part of a continued line.
            cut.max = cut.max.saturating_sub(line.len());
            let text = value_of(&line);
            let mut it = text.chars();
            let mut continued = false;
            while let Some(c) = it.next() {
                if c == '\\' && !raw {
                    match it.next() {
                        Some(n) => chars.push((n, true)),
                        None => continued = true,
                    }
                } else {
                    chars.push((c, false));
                }
            }
            if !(continued && terminated && cut.max > 0)
                || chars.len() >= self.ctx.limits.max_variable_bytes
                || !self.spend()
            {
                break terminated && !continued;
            }
        };
        if let Some(n) = reading {
            self.pop_fd_input(n, depth);
        }
        // A line longer than a variable holds: the command line ends rather than go on
        // with a part of it.
        if chars.iter().map(|c| c.0.len_utf8()).sum::<usize>()
            > self.ctx.limits.max_variable_bytes.max(4096)
        {
            self.ctx.meter.overrun();
            return Outcome::status(self.status);
        }
        o.status = i32::from(!complete);
        let whole = |c: &[(char, bool)]| c.iter().map(|c| c.0).collect::<String>();
        if vars.is_empty() && array.is_none() {
            self.set_var("REPLY".into(), whole(&chars));
            return o;
        }
        let ifs: HashSet<char> = self.vars.get("IFS").map_or_else(
            || HashSet::from([' ', '\t', '\n']),
            |s| {
                self.ctx.meter.work(s.len() as u64 / 8);
                s.chars().collect()
            },
        );
        let delimiter = |c: &(char, bool)| !c.1 && ifs.contains(&c.0);
        let blank = |c: &(char, bool)| delimiter(c) && matches!(c.0, ' ' | '\t' | '\n');
        let skip_blanks = |at: &mut usize| {
            while chars.get(*at).is_some_and(blank) {
                *at += 1;
            }
        };
        // A field and the delimiter that ends it.
        let field = |at: &mut usize| -> String {
            let start = *at;
            while chars.get(*at).is_some_and(|c| !delimiter(c)) {
                *at += 1;
            }
            let value = whole(chars.get(start..*at).unwrap_or_default());
            skip_blanks(at);
            if chars.get(*at).is_some_and(|c| delimiter(c) && !blank(c)) {
                *at += 1;
                skip_blanks(at);
            }
            value
        };
        let mut at = 0;
        skip_blanks(&mut at);
        if let Some(a) = array {
            let mut fields = Vec::new();
            while at < chars.len() && fields.len() < self.ctx.limits.max_array_elements {
                fields.push(field(&mut at));
            }
            if self.vars.clear_array(&a, false, &self.ctx.limits).is_ok() {
                for (k, v) in fields.iter().enumerate() {
                    self.set_element(&a, &Key::Index(k as u64), v);
                }
            }
            return o;
        }
        let n = vars.len();
        for (k, v) in vars.iter().enumerate() {
            let value = if k + 1 < n {
                field(&mut at)
            } else {
                // The last name takes the rest, delimiters included, unless the rest is
                // one field and its delimiter.
                let mut after = at;
                let one = field(&mut after);
                if after >= chars.len() {
                    one
                } else {
                    let mut end = chars.len();
                    while end > at && chars.get(end - 1).is_some_and(blank) {
                        end -= 1;
                    }
                    whole(chars.get(at..end).unwrap_or_default())
                }
            };
            self.set_var(v.clone(), value);
        }
        o
    }

    /// `select var in words; do body; done`: a numbered menu until `break` or end of
    /// input. The menu line and the prompt are the dialect's texts.
    async fn run_select(
        &mut self,
        var: &str,
        words: Option<&[syntax::Word]>,
        body: &syntax::Script,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) {
        let items: Vec<String> = match words {
            None => {
                if !self.ctx.meter.build(list_cost(&self.positional)) {
                    return;
                }
                self.positional.clone()
            }
            Some(ws) => self
                .expand_words(ws, out, io)
                .await
                .iter()
                .map(|b| value_of(b))
                .collect(),
        };
        if self.expand_failed {
            self.expand_failed = false;
            return;
        }
        self.status = 0;
        if items.is_empty() {
            return;
        }
        self.loop_depth += 1;
        let mut menu = true;
        while !self.stopped() && self.spend() {
            if menu {
                for (i, word) in items.iter().enumerate() {
                    let mut x = x1("n", i + 1);
                    x.insert("word", Value::from(word.clone()));
                    let Some(t) = self.text("select", "item", x) else {
                        break;
                    };
                    self.emit_err(out, &octets::encode(&t));
                    if self.stopped() {
                        break;
                    }
                }
            }
            let prompt = self.vars.get("PS3").map(str::to_owned).unwrap_or_else(|| {
                self.text("select", "prompt", BTreeMap::new())
                    .unwrap_or_default()
            });
            // The terminal shows the prompt itself; otherwise it is written here.
            let piped = !self.stdin_stack.is_empty() || !self.interactive || self.capture > 0;
            if piped {
                self.emit_err(out, &octets::encode(&prompt));
            }
            let mut none = None;
            let line = match self
                .read_line_input(&mut none, Cut::LINE, Some(&prompt), true, out, io)
                .await
            {
                Ok(Some((line, _))) => value_of(&line),
                Ok(None) => {
                    if let Some(t) = self.text("select", "eof", BTreeMap::new()) {
                        self.emit_out(out, &octets::encode(&t));
                    }
                    self.status = 1;
                    break;
                }
                Err(()) => break,
            };
            menu = line.is_empty();
            if menu {
                continue;
            }
            let chosen = line
                .trim()
                .parse::<usize>()
                .ok()
                .and_then(|n| n.checked_sub(1))
                .and_then(|n| items.get(n))
                .cloned()
                .unwrap_or_default();
            self.set_var("REPLY".into(), line);
            self.set_var(var.to_owned(), chosen);
            self.run_script(body, out, io).await;
            if !self.loop_continues() {
                break;
            }
        }
        self.loop_depth -= 1;
    }

    /// `getopts optstring name [argument…]`.
    fn b_getopts(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let [spec, var, rest @ ..] = args else {
            self.fail(&mut o, name, "usage", BTreeMap::new(), 2);
            return o;
        };
        if !valid_name(var.as_bytes()) {
            self.fail(
                &mut o,
                name,
                "invalid_identifier",
                x1("name", var.clone()),
                2,
            );
            return o;
        }
        let ind = self
            .vars
            .get("OPTIND")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(1)
            .max(1);
        // How far into a group of letters the last call came, unless OPTIND was moved.
        // Some shells move OPTIND on as soon as they start a group (`early_optind`).
        let (ind, mut at) = match self.getopts_at {
            Some((shown, index, c)) if shown == ind => (index, c),
            _ => (ind, 1),
        };
        let set = |key: &str| {
            self.d
                .option(name, key)
                .and_then(serde_json::Value::as_bool)
                == Some(true)
        };
        let (early, empty_optarg) = (set("early_optind"), set("optarg_empty"));
        let list = if rest.is_empty() {
            &self.positional
        } else {
            rest
        };
        let arg = list.get(ind - 1);
        let letters: Vec<char> = arg.map_or_else(Vec::new, |a| a.chars().collect());
        self.ctx.meter.work(letters.len() as u64);
        let option = letters.first() == Some(&'-') && letters.len() > 1 && letters != ['-', '-'];
        let Some(&letter) = letters.get(at).filter(|_| option) else {
            let next = ind.saturating_add(usize::from(letters == ['-', '-']));
            self.getopts_at = None;
            self.set_var("OPTIND".into(), next.to_string());
            self.set_var(var.clone(), "?".into());
            self.vars.unset("OPTARG");
            o.status = 1;
            return o;
        };
        at += 1;
        let used = at >= letters.len();
        let mut next = if used { ind.saturating_add(1) } else { ind };
        let quiet = spec.starts_with(':');
        let wants = spec
            .split_once(letter)
            .filter(|_| letter != ':')
            .map(|(_, after)| after.starts_with(':'));
        let mut value = None;
        let mut found = letter.to_string();
        let mut complaint = None;
        match wants {
            Some(true) if !used => {
                value = Some(letters.get(at..).unwrap_or_default().iter().collect());
                next = ind.saturating_add(1);
            }
            Some(true) => match list.get(ind) {
                Some(v) => {
                    value = Some(v.clone());
                    next = ind.saturating_add(2);
                }
                None => {
                    complaint = Some("missing_argument");
                    found = if quiet { ":".into() } else { "?".into() };
                    value = quiet.then(|| letter.to_string());
                }
            },
            Some(false) => {}
            None => {
                complaint = Some("illegal_option");
                found = "?".into();
                value = quiet.then(|| letter.to_string());
            }
        }
        let shown = if next == ind && early {
            ind.saturating_add(1)
        } else {
            next
        };
        self.getopts_at = (next == ind).then_some((shown, ind, at));
        self.set_var("OPTIND".into(), shown.to_string());
        self.set_var(var.clone(), found);
        match value {
            Some(v) => self.set_var("OPTARG".into(), v),
            None if empty_optarg && complaint.is_none() => {
                self.set_var("OPTARG".into(), String::new());
            }
            None => {
                self.vars.unset("OPTARG");
            }
        }
        if let Some(key) = complaint.filter(|_| !quiet) {
            let x = x1("option", letter.to_string());
            if let Some(t) = self.text(name, key, x) {
                o.stderr = octets::encode(&t).into_owned();
            }
        }
        o
    }

    /// `mapfile [-t] [-d c] [-n count] [-s skip] [-O origin] [array]`.
    async fn b_mapfile(
        &mut self,
        name: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut o = Outcome::default();
        let mut strip = false;
        let mut delim = b'\n';
        let (mut count, mut skip, mut origin) = (0usize, 0usize, None);
        let mut array = "MAPFILE".to_owned();
        let mut i = 0;
        while let Some(a) = args.get(i) {
            i += 1;
            let number = || args.get(i).and_then(|v| v.parse::<usize>().ok());
            match a.as_str() {
                "-t" => strip = true,
                "-d" => {
                    delim = args.get(i).and_then(|d| d.bytes().next()).unwrap_or(0);
                    i += 1;
                }
                "-n" | "-s" | "-O" => {
                    let Some(n) = number() else {
                        return self.bad_option_outcome(name, a);
                    };
                    match a.as_str() {
                        "-n" => count = n,
                        "-s" => skip = n,
                        _ => origin = Some(n),
                    }
                    i += 1;
                }
                s if s.starts_with('-') && s.len() > 1 => return self.bad_option_outcome(name, s),
                v => array = v.to_owned(),
            }
        }
        if !valid_name(array.as_bytes()) {
            self.fail(&mut o, name, "invalid_identifier", x1("name", array), 1);
            return o;
        }
        let data = match stdin {
            Some(d) => d,
            None => match self.inherited_stdin(false, Want::All, out, io).await {
                Ok(d) => d.unwrap_or_default(),
                Err(()) => return Outcome::status(self.status),
            },
        };
        if origin.is_none()
            && let Err(e) = self.vars.clear_array(&array, false, &self.ctx.limits)
        {
            self.variable_anomaly(&array, e);
            return Outcome::status(1);
        }
        let take = if count == 0 { usize::MAX } else { count };
        let lines = data.split_inclusive(|c| *c == delim).skip(skip).take(take);
        let start = origin.unwrap_or(0) as u64;
        for (k, line) in lines.enumerate() {
            if k >= self.ctx.limits.max_array_elements || !self.ctx.meter.build(line.len()) {
                break;
            }
            let line = match line.strip_suffix(&[delim]) {
                Some(bare) if strip => bare,
                _ => line,
            };
            self.set_element(
                &array,
                &Key::Index(start.saturating_add(k as u64)),
                &value_of(line),
            );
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
            // A mistake here fails the command, and the line goes on.
            self.in_let = true;
            let value = self.arith_eval(a, out).await;
            self.in_let = false;
            match value {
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
        let mut format: Option<String> = None;
        let mut nums = Vec::new();
        let mut i = 0;
        while let Some(a) = args.get(i) {
            i += 1;
            match a.as_str() {
                "-s" | "--separator" => {
                    sep = args.get(i).cloned().unwrap_or_default();
                    i += 1;
                }
                "-f" | "--format" => {
                    format = args.get(i).cloned();
                    i += 1;
                }
                "-w" | "--equal-width" => width = true,
                s if s.starts_with("-s") => sep = s[2..].to_owned(),
                s if s.starts_with("-f") => format = Some(s[2..].to_owned()),
                s if s.starts_with("--separator=") => sep = s[12..].to_owned(),
                s if s.starts_with("--format=") => format = Some(s[9..].to_owned()),
                s if s.starts_with('-') && s.parse::<f64>().is_err() => {
                    return self.bad_option_outcome(name, s);
                }
                s => nums.push(s.to_owned()),
            }
        }
        // Decimals are counted in units of the finest one written.
        let decimals = nums
            .iter()
            .take(nums.len().saturating_sub(usize::from(nums.len() > 1)))
            .map(|s| s.split_once('.').map_or(0, |(_, f)| f.len()))
            .max()
            .unwrap_or(0)
            .min(9);
        let scale = 10i64.pow(u32::try_from(decimals).unwrap_or(0));
        let scaled = |s: &str| -> Option<i64> {
            if let Ok(n) = s.parse::<i64>() {
                return n.checked_mul(scale);
            }
            let f = s.parse::<f64>().ok().filter(|f| f.is_finite())?;
            let v = (f * scale as f64).round();
            (v.abs() < 9e15).then_some(v as i64)
        };
        let parsed: Result<Vec<i64>, String> = nums
            .iter()
            .map(|s| scaled(s).ok_or_else(|| s.clone()))
            .collect();
        let v = match parsed {
            Ok(v) => v,
            Err(bad) => {
                self.fail(&mut o, name, "invalid_number", x1("arg", bad), 1);
                return o;
            }
        };
        let (first, step, last) = match v.as_slice() {
            [l] => (scale, scale, *l),
            [f, l] => (*f, scale, *l),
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
        let shown = |n: i64| {
            if decimals == 0 {
                n.to_string()
            } else {
                let sign = if n < 0 { "-" } else { "" };
                let n = n.unsigned_abs();
                let scale = scale.unsigned_abs();
                format!("{sign}{}.{:0decimals$}", n / scale, n % scale)
            }
        };
        let w = if width {
            shown(first).len().max(shown(last).len())
        } else {
            0
        };
        let max = self.output_bound();
        let mut cur = first;
        let mut text = Vec::new();
        let mut any = false;
        // Built item by item: the separator is the caller's and may be of any length.
        while (step > 0 && cur <= last) || (step < 0 && cur >= last) {
            let mut item = shown(cur);
            if let Some(f) = &format {
                let value = if decimals == 0 {
                    item.clone()
                } else {
                    format!("{}", cur as f64 / scale as f64)
                };
                let made = super::printf::printf(f.as_bytes(), &[value.into_bytes()], 4096);
                item = String::from_utf8_lossy(&made).into_owned();
            } else if item.len() < w {
                let pad = "0".repeat(w - item.len());
                let at = usize::from(item.starts_with('-'));
                item.insert_str(at, &pad);
            }
            let gap: &[u8] = if any { sep.as_bytes() } else { b"" };
            if text
                .len()
                .saturating_add(gap.len())
                .saturating_add(item.len())
                > max
            {
                break;
            }
            if !self.ctx.meter.work(1) || !self.ctx.meter.append(&mut text, gap) {
                break;
            }
            text.extend_from_slice(item.as_bytes());
            any = true;
            match cur.checked_add(step) {
                Some(n) => cur = n,
                None => break,
            }
        }
        if any {
            text.push(b'\n');
            o.stdout = text;
        }
        o
    }

    /// `expr string : pattern`: a basic regular expression anchored at the start.
    fn expr_match(&self, string: &str, pattern: &str) -> Option<String> {
        let ere = format!("^(?:{})", text::bre_to_ere(pattern));
        if !self.ctx.meter.work(regex_work(&ere, string.len())) {
            return None;
        }
        let re = text::matcher(&ere, false, true, false, false).ok()?;
        let string = octets::encode(string);
        let found = re.captures(&string);
        Some(if re.captures_len() > 1 {
            found
                .and_then(|c| c.get(1))
                .map(|m| value_of(m.as_bytes()))
                .unwrap_or_default()
        } else {
            found
                .and_then(|c| c.get(0))
                .map_or(0, |m| m.len())
                .to_string()
        })
    }

    fn b_expr(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let r = match args {
            [] => {
                self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 2);
                return o;
            }
            [a] => Some(a.clone()),
            [a, op, b] if op == ":" => self.expr_match(a, b),
            [k, a, b] if k == "match" => self.expr_match(a, b),
            [k, a, b] if k == "index" => Some(
                a.chars()
                    .position(|c| b.contains(c))
                    .map_or(0, |i| i + 1)
                    .to_string(),
            ),
            [k, s, from, len] if k == "substr" => {
                Some(match (from.parse::<usize>(), len.parse::<usize>()) {
                    (Ok(from @ 1..), Ok(len)) => s.chars().skip(from - 1).take(len).collect(),
                    _ => String::new(),
                })
            }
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

    fn variable_is_set(&self, name: &str) -> bool {
        match name.strip_suffix(']').and_then(|n| n.split_once('[')) {
            Some((n, "@" | "*")) => !self.vars.values(n).is_empty(),
            Some((n, sub)) => {
                let key = if self.vars.is_assoc(n) {
                    Some(Key::Name(sub.to_owned()))
                } else {
                    sub.parse().ok().map(Key::Index)
                };
                key.is_some_and(|k| self.vars.element(n, &k).is_some())
            }
            None => self.lookup(name).is_some(),
        }
    }

    fn option_is_on(&self, name: &str) -> bool {
        match name {
            "errexit" => self.opts.errexit,
            "noglob" => self.opts.noglob,
            "nounset" => self.opts.nounset,
            "pipefail" => self.opts.pipefail,
            "xtrace" => self.opts.xtrace,
            _ => false,
        }
    }

    // -----------------------------------------------------------------------------------
    // [[ … ]]
    // -----------------------------------------------------------------------------------

    /// Evaluates `[[ … ]]`; `None` after an error (the status is then set).
    ///
    /// The tree is walked with a list of what is left to do, not by recursion: one level of
    /// an asynchronous call takes kilobytes of stack.
    async fn eval_cond(
        &mut self,
        c: &Cond,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Option<bool> {
        enum Step<'c> {
            Eval(&'c Cond),
            Negate,
            And(&'c Cond),
            Or(&'c Cond),
        }
        let mut steps = vec![Step::Eval(c)];
        let mut value = false;
        while let Some(step) = steps.pop() {
            match step {
                Step::Negate => value = !value,
                Step::And(right) if value => steps.push(Step::Eval(right)),
                Step::Or(right) if !value => steps.push(Step::Eval(right)),
                Step::And(_) | Step::Or(_) => {}
                Step::Eval(c) => {
                    if !self.ctx.meter.work(16) {
                        return None;
                    }
                    match c {
                        Cond::Not(c) => steps.extend([Step::Negate, Step::Eval(c)]),
                        Cond::And(a, b) => steps.extend([Step::And(b), Step::Eval(a)]),
                        Cond::Or(a, b) => steps.extend([Step::Or(b), Step::Eval(a)]),
                        leaf => value = self.eval_test(leaf, out, io).await?,
                    }
                }
            }
        }
        Some(value)
    }

    /// One test of a `[[ … ]]` expression.
    fn eval_test<'a>(
        &'a mut self,
        c: &'a Cond,
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Option<bool>> {
        Box::pin(async move {
            Some(match c {
                // The connectives are walked by the caller.
                Cond::Not(_) | Cond::And(..) | Cond::Or(..) => return None,
                Cond::Word(w) => !self.cond_word(w, out, io).await?.is_empty(),
                Cond::Unary(op, w) => {
                    let v = self.cond_word(w, out, io).await?;
                    self.test_unary(op, &v)?
                }
                Cond::Binary(l, op, r) => {
                    let left = self.cond_word(l, out, io).await?;
                    match op.as_str() {
                        "=" | "==" | "!=" => {
                            let (pattern, active) = self.expand_pattern(r, out, io).await;
                            let hit = super::engine::fnmatch_metered(
                                &pattern,
                                &active,
                                &octets::encode(&left),
                                &self.ctx.meter,
                            );
                            hit != (op == "!=")
                        }
                        "=~" => {
                            let (pattern, active) = self.expand_pattern(r, out, io).await;
                            self.cond_regex(&left, &pattern, &active)?
                        }
                        _ => {
                            let right = self.cond_word(r, out, io).await?;
                            match op.as_str() {
                                "<" => left < right,
                                ">" => left > right,
                                "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge" => {
                                    let a = self.cond_number(&left, out).await?;
                                    let b = self.cond_number(&right, out).await?;
                                    match op.as_str() {
                                        "-eq" => a == b,
                                        "-ne" => a != b,
                                        "-lt" => a < b,
                                        "-le" => a <= b,
                                        "-gt" => a > b,
                                        _ => a >= b,
                                    }
                                }
                                _ => {
                                    let mut o = Outcome::default();
                                    let name = self.d.dialect.shell_name.clone();
                                    self.test_binary(&name, &left, op, &right, &mut o)??
                                }
                            }
                        }
                    }
                }
            })
        })
    }

    /// A word inside `[[ ]]`: expanded, neither split nor globbed.
    async fn cond_word(
        &mut self,
        w: &Word,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Option<String> {
        let v = self.expand_flat(w, out, io).await;
        (!self.expand_failed).then(|| value_of(&v))
    }

    /// An operand of `-eq` and friends is an arithmetic expression.
    async fn cond_number(&mut self, expr: &str, out: &mut Response) -> Option<i64> {
        if expr.trim().is_empty() {
            return Some(0);
        }
        self.arith_eval(expr, out).await
    }

    /// `[[ s =~ re ]]`: quoted parts of the pattern are literal; sets `BASH_REMATCH`.
    fn cond_regex(&mut self, string: &str, pattern: &[u8], active: &[bool]) -> Option<bool> {
        use std::fmt::Write as _;
        let mut ere = String::new();
        for (b, unquoted) in pattern.iter().zip(active) {
            if b.is_ascii() && (*unquoted || b.is_ascii_alphanumeric()) {
                ere.push(char::from(*b));
            } else {
                let _ = write!(ere, "\\x{b:02X}");
            }
        }
        if !self.ctx.meter.work(regex_work(&ere, string.len())) {
            return None;
        }
        let Ok(re) = text::matcher(&ere, false, true, false, false) else {
            self.status = 2;
            return None;
        };
        let found: Vec<String> = re
            .captures(&octets::encode(string))
            .map(|c| {
                c.iter()
                    .take(self.ctx.limits.max_array_elements)
                    .map(|m| m.map(|m| value_of(m.as_bytes())).unwrap_or_default())
                    .collect()
            })
            .unwrap_or_default();
        if self
            .vars
            .clear_array("BASH_REMATCH", false, &self.ctx.limits)
            .is_ok()
        {
            for (k, v) in found.iter().enumerate() {
                self.set_element("BASH_REMATCH", &Key::Index(k as u64), v);
            }
        }
        Some(!found.is_empty())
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
        if matches!(op, "-e" | "-r" | "-p") && self.proc_sub(arg).is_some() {
            return Some(true);
        }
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
            "-v" if self.d.dialect.grammar.double_bracket => self.variable_is_set(arg),
            "-o" if self.d.dialect.grammar.double_bracket => self.option_is_on(arg),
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
            // With three arguments a binary operator in the middle wins over `!` and `(`.
            [
                l,
                op @ ("=" | "==" | "!=" | "<" | ">" | "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge"
                | "-nt" | "-ot" | "-ef"),
                r,
            ] => self.test_binary(name, l, op, r, o).flatten(),
            [op, s] => match self.test_unary(op, s) {
                Some(v) => Some(v),
                None => {
                    self.fail(o, name, "unary_expected", operands(op, a), 2);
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
                        self.fail(o, name, "binary_expected", operands(op, a), 2);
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
                let op = a.get(1).copied().unwrap_or_default();
                self.fail(o, name, "too_many_arguments", operands(op, a), 2);
                None
            }
        }
    }
}

/// What a complaint of `test` names: the operator at fault, and the first two operands
/// (shells differ in which of the three they show).
fn operands(op: &str, a: &[&str]) -> BTreeMap<&'static str, Value> {
    let mut x = x1("op", op.to_owned());
    let at = |k: usize| a.get(k).copied().unwrap_or_default().to_owned();
    x.insert("first", Value::from(at(0)));
    x.insert("second", Value::from(at(1)));
    x
}

/// Whether `imp` is one of the language built-ins of this module.
pub(super) fn is_language_builtin(imp: &str) -> bool {
    matches!(
        imp,
        "test"
            | "read"
            | "local"
            | "declare"
            | "readonly"
            | "unset"
            | "trap"
            | "kill"
            | "getopts"
            | "mapfile"
            | "readarray"
            | "fg"
            | "bg"
            | "return"
            | "shift"
            | "set"
            | "break"
            | "continue"
            | "eval"
            | "let"
            | "jobs"
            | "pushd"
            | "popd"
            | "dirs"
            | "hash"
            | "disown"
            | "suspend"
            | "caller"
            | "compgen"
            | "wait"
            | "seq"
            | "expr"
    )
}

/// Whether a stdin-reading built-in invoked with `args` has no file operand, or one that is
/// its standard input.
pub(super) fn reads_stdin(imp: &str, args: &[String]) -> bool {
    let with_value = match imp {
        "head" | "tail" => "nc",
        "grep" => "eABCmf",
        "sort" => "ktoS",
        "cut" => "dfcb",
        "awk" => "Fvf",
        "uniq" => "fsw",
        "base64" => "w",
        "tr" | "tee" | "xargs" => return true,
        "dd" => {
            return args
                .iter()
                .all(|a| a.strip_prefix("if=").is_none_or(is_stdin_path));
        }
        // `. /dev/stdin`
        "source" => return args.first().is_some_and(|a| is_stdin_path(a)),
        "cat" | "wc" | "sh" | "md5sum" | "sha1sum" | "sha224sum" | "sha256sum" | "sha384sum"
        | "sha512sum" => "",
        "od" => "AtNj",
        "hexdump" => "nse",
        "xxd" => "gclso",
        "strings" => "nt",
        "sed" => "e",
        "rev" | "tac" => "s",
        "nl" => "bnwsvi",
        "paste" => "d",
        "cksum" => "",
        "chpasswd" => return true,
        "passwd" => return args.iter().all(|a| !a.starts_with('-')),
        "crontab" => {
            return !args
                .iter()
                .any(|a| a.len() > 1 && a.starts_with('-') && a.contains(['l', 'r', 'e']));
        }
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
        "sed" if !args.iter().any(|a| a == "-e" || a == "-ne") => 1,
        "awk" => 1,
        _ => 0,
    };
    let files = operands.get(skip..).unwrap_or_default();
    files.is_empty() || files.iter().any(|f| f == "-" || is_stdin_path(f))
}
