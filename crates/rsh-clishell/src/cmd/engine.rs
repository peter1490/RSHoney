//! The `cmd.exe` engine: state, expansion, paths, execution, redirections, `if`, `for`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use indexmap::IndexMap;
use minijinja::value::Value;
use rsh_base::BoxFuture;
use sha2::{Digest, Sha256};

use super::batch::{Frame, has_path};
use super::dialect::{CmdPersona, CompiledCmd};
use super::files::Completion;
use super::parse::{
    self, Cmd, CmpOp, Cond, ForCmd, ForKind, IfCmd, Join, Node, ParseError, Target,
};
use crate::engine::{FlushResult, Interaction, Response, SessionCtx, Stream};
use crate::error::DialectError;
use crate::event::{
    EngineKind, MissReason, ParsedCommand, ParsedLine, ResponseSource, ShellEvent, SignalKind,
    TermSize, WriteCause,
};
use crate::meter::Exhausted;
use crate::raw::RawText;
use crate::shell::{
    Appended, CommandSpec, Creator, DirEntry, FileKind, FileMeta, FsError, ShellFs, VPath,
    attribute,
};
use crate::template::to_value;
use crate::term::CompletionResult;

/// A Windows path: drive letter (upper case) and components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct WinPath {
    pub drive: char,
    pub comps: Vec<String>,
}

impl WinPath {
    /// `C:\dir\file`.
    pub fn show(&self) -> String {
        format!("{}:\\{}", self.drive, self.comps.join("\\"))
    }

    pub fn parent(&self) -> WinPath {
        let mut p = self.clone();
        p.comps.pop();
        p
    }

    pub fn join(&self, name: &str) -> WinPath {
        let mut p = self.clone();
        p.comps.push(name.to_owned());
        p
    }

    pub fn name(&self) -> Option<&str> {
        self.comps.last().map(String::as_str)
    }
}

/// Output of commands in order, bounded.
#[derive(Debug, Default)]
pub(super) struct Out {
    pub chunks: Vec<(Stream, Vec<u8>, u64)>,
    pub bytes: usize,
    /// Something was cut off at the limit on the way here.
    pub cut: bool,
}

impl Out {
    pub fn push(&mut self, s: Stream, b: Vec<u8>, delay: u64, max: usize) {
        if b.is_empty() && delay == 0 {
            return;
        }
        let room = max.saturating_sub(self.bytes);
        let mut b = b;
        self.cut |= b.len() > room;
        b.truncate(room);
        self.bytes = self.bytes.saturating_add(b.len());
        self.chunks.push((s, b, delay));
    }

    pub fn extend(&mut self, o: Out, max: usize) {
        self.cut |= o.cut;
        for (s, b, d) in o.chunks {
            self.push(s, b, d, max);
        }
    }

    /// Removes and returns standard output (what a pipe or `for /f` consumes).
    pub fn take_stdout(&mut self) -> Vec<u8> {
        let mut data = Vec::new();
        let mut keep = Vec::new();
        for (s, b, d) in std::mem::take(&mut self.chunks) {
            if s == Stream::Stdout {
                data.extend(b);
                if d > 0 {
                    keep.push((Stream::Stdout, Vec::new(), d));
                }
            } else {
                keep.push((s, b, d));
            }
        }
        self.bytes = keep.iter().map(|(_, b, _)| b.len()).sum();
        self.chunks = keep;
        data
    }
}

/// Result of one simple command before redirection.
#[derive(Debug, Default)]
pub(super) struct Res {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: i32,
    pub missing: Option<MissReason>,
    pub delay_ms: u64,
    /// The command does not set ERRORLEVEL: `status` is the old one.
    pub kept: bool,
}

impl Res {
    pub fn status(status: i32) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }

    /// The result of a command that leaves ERRORLEVEL as it is.
    pub fn keep(status: i32) -> Self {
        Self {
            kept: true,
            ..Self::status(status)
        }
    }
}

/// Where a redirected stream goes.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Dest {
    Console(Stream),
    Null,
    File(usize),
}

/// The output redirections of one command, their files already created or truncated.
struct Sinks {
    /// Destination of descriptors 0 (unused), 1 and 2.
    dest: [Dest; 3],
    /// Target files with the path as written.
    files: Vec<(VPath, String)>,
}

/// A jump out of the commands being run, inside a batch file.
pub(super) enum Flow {
    /// `goto label`.
    Goto(String),
    /// `goto :eof`, `exit /b`: leave the batch context.
    Return,
    /// An error that ends every batch context.
    Terminate,
    /// Another batch file started without `call` takes the place of this one.
    Transfer(Box<Frame>),
}

/// What a child command processor changes without its parent seeing it.
pub(super) struct Snapshot {
    vars: Arc<Vars>,
    cwds: BTreeMap<char, Vec<String>>,
    drive: char,
    delayed: bool,
    echo_on: bool,
    pushed: Vec<(char, Vec<String>)>,
}

/// Upper-case name → (name as set, value).
pub(super) type Vars = IndexMap<String, (String, String)>;

/// The `cmd.exe` emulator over a virtual filesystem.
pub struct CmdEngine {
    pub(super) d: Arc<CompiledCmd>,
    pub(super) persona: CmdPersona,
    pub(super) fs: Box<dyn ShellFs>,
    pub(super) ctx: Arc<SessionCtx>,
    /// Shared with the snapshots of child processors until one of them writes.
    pub(super) vars: Arc<Vars>,
    pub(super) drive: char,
    /// Current directory of each drive.
    pub(super) cwds: BTreeMap<char, Vec<String>>,
    pub(super) status: i32,
    pub(super) delayed: bool,
    pub(super) echo_on: bool,
    pub(super) tty: bool,
    pub(super) size: TermSize,
    pub(super) line: Vec<u8>,
    budget: usize,
    budget_reported: bool,
    /// Downloads the line asked for so far.
    fetches: usize,
    truncation_reported: bool,
    pub(super) depth: usize,
    pub(super) logout: bool,
    pub(super) stop: bool,
    /// Drive and directory `popd` returns to, innermost last.
    pub(super) pushed: Vec<(char, Vec<String>)>,
    /// Batch contexts, innermost last.
    pub(super) batch: Vec<Frame>,
    pub(super) flow: Option<Flow>,
    /// Command lists being run inside one another.
    level: usize,
    /// Whether the last command succeeded: what `&&` and `||` test. A command that does
    /// not set ERRORLEVEL succeeds whatever it holds.
    succeeded: bool,
    /// Batch contexts open, those of child processors and their parents together.
    pub(super) contexts: usize,
    /// Greater than zero while output is consumed (pipe, redirection, child processor) and
    /// so must not reach the terminal yet.
    pub(super) capture: usize,
    /// The answer to the line being run, as far as it has reached the terminal.
    live: Response,
    source: Option<ResponseSource>,
    /// The names Tab is cycling through.
    pub(super) completion: Mutex<Option<Completion>>,
    facts_v: Value,
    data_v: Value,
}

impl std::fmt::Debug for CmdEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CmdEngine")
            .field("dialect", &self.d.dialect.name)
            .field("cwd", &self.cwd())
            .finish()
    }
}

/// Built-ins that are part of `cmd` itself (no `.exe`).
const INTERNAL: &[&str] = &[
    "call", "cd", "cls", "copy", "del", "dir", "echo", "endlocal", "exit", "goto", "mkdir", "move",
    "popd", "pushd", "rem", "ren", "rmdir", "set", "setlocal", "shift", "start", "type", "ver",
];

fn is_nul(p: &str) -> bool {
    let p = p.trim_matches('"').trim_end_matches(':');
    p.eq_ignore_ascii_case("nul")
}

fn is_con(p: &str) -> bool {
    let p = p.trim_matches('"').trim_end_matches(':');
    p.eq_ignore_ascii_case("con")
}

/// Case-insensitive wildcard match (`*`, `?`; `*.*` matches every name).
pub(super) fn wild_match(pattern: &str, name: &str) -> bool {
    if pattern == "*.*" || pattern == "*" {
        return true;
    }
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        match p.get(pi) {
            Some('*') => {
                star = Some((pi, ni));
                pi += 1;
            }
            Some(&c) if c == '?' || Some(&c) == n.get(ni) => {
                pi += 1;
                ni += 1;
            }
            _ => match star {
                Some((sp, sn)) => {
                    pi = sp + 1;
                    ni = sn + 1;
                    star = Some((sp, sn + 1));
                }
                None => return false,
            },
        }
    }
    while p.get(pi) == Some(&'*') {
        pi += 1;
    }
    // A trailing `.` or `.*` also matches a name without extension.
    let rest: String = p.get(pi..).unwrap_or_default().iter().collect();
    rest.is_empty() || rest == "." || rest == ".*"
}

pub(super) fn has_wildcard(s: &str) -> bool {
    s.contains(['*', '?'])
}

/// Integer as `cmd` reads it in comparisons and `set /a`: decimal, `0x` hex, leading-zero
/// octal, optional sign.
pub(super) fn parse_int(s: &str) -> Option<i64> {
    let s = s.trim();
    let (neg, body) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    if body.is_empty() {
        return None;
    }
    let v = if let Some(h) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        i64::from_str_radix(h, 16).ok()?
    } else if body.len() > 1 && body.starts_with('0') {
        i64::from_str_radix(body.get(1..)?, 8).ok()?
    } else {
        body.parse::<i64>().ok()?
    };
    Some(if neg { v.wrapping_neg() } else { v })
}

impl CmdEngine {
    /// A new engine. Fails if the persona's directory is not on a dialect drive or does not
    /// exist in `fs`.
    pub fn new(
        d: Arc<CompiledCmd>,
        persona: CmdPersona,
        fs: Box<dyn ShellFs>,
        ctx: Arc<SessionCtx>,
        tty: bool,
        size: TermSize,
    ) -> Result<Self, DialectError> {
        let first = d.drives.first().map_or('C', |(c, _)| *c);
        let mut e = Self {
            facts_v: to_value(&persona.facts),
            data_v: to_value(&d.dialect.data),
            delayed: d.dialect.delayed_expansion,
            d,
            persona,
            fs,
            ctx,
            vars: Arc::default(),
            drive: first,
            cwds: BTreeMap::new(),
            status: 0,
            echo_on: true,
            tty,
            size,
            line: Vec::new(),
            budget: 0,
            budget_reported: false,
            fetches: 0,
            truncation_reported: false,
            depth: 0,
            logout: false,
            stop: false,
            pushed: Vec::new(),
            batch: Vec::new(),
            flow: None,
            level: 0,
            succeeded: true,
            contexts: 0,
            capture: 0,
            live: Response::default(),
            source: None,
            completion: Mutex::new(None),
        };
        let start = e
            .parse_win(&e.persona.cwd.clone())
            .map_err(|err| DialectError::new("persona.cwd", err.to_string()))?;
        let (vp, shown) = e
            .locate(&start)
            .map_err(|err| DialectError::new("persona.cwd", err.to_string()))?;
        match e.fs.stat(&vp) {
            Ok(m) if m.kind == FileKind::Dir => {}
            _ => return Err(DialectError::new("persona.cwd", "not a directory")),
        }
        e.drive = shown.drive;
        e.cwds.insert(shown.drive, shown.comps);
        let env = e.d.dialect.env.clone();
        for (k, v) in &env {
            let ctx = e.context(BTreeMap::new());
            let value =
                e.d.templates
                    .render_inline(v, &ctx)
                    .map_err(|err| DialectError::new(format!("env.{k}"), err.to_string()))?;
            e.set_var(k, &value);
        }
        Ok(e)
    }

    pub fn dialect_name(&self) -> &str {
        &self.d.dialect.name
    }

    /// The current directory, `C:\…` form.
    pub fn cwd(&self) -> String {
        self.cwd_path().show()
    }

    pub(super) fn cwd_path(&self) -> WinPath {
        WinPath {
            drive: self.drive,
            comps: self.cwds.get(&self.drive).cloned().unwrap_or_default(),
        }
    }

    /// The filesystem, to persist the actor's changes.
    pub fn into_fs(self) -> Box<dyn ShellFs> {
        self.fs
    }

    pub fn set_size(&mut self, size: TermSize) {
        self.size = size;
    }

    /// Whether output goes to a terminal (which translates line ends itself).
    pub fn set_tty(&mut self, tty: bool) {
        self.tty = tty;
    }

    pub fn prompt(&mut self) -> String {
        let src = self.d.dialect.prompt.clone();
        self.render_inline(&src, BTreeMap::new())
            .unwrap_or_default()
    }

    pub fn banner(&mut self) -> Option<String> {
        let src = self.d.dialect.banner.clone()?;
        self.render_inline(&src, BTreeMap::new())
    }

    pub fn logout_text(&mut self) -> Option<String> {
        let src = self.d.dialect.logout_text.clone()?;
        self.render_inline(&src, BTreeMap::new())
    }

    /// Tab: replaces the word before the cursor with the next file name it begins.
    pub fn complete(&self, before_cursor: &[u8]) -> CompletionResult {
        self.complete_name(before_cursor)
    }

    /// No inline help: `?` is an ordinary character.
    pub fn help(&self, _before_cursor: &[u8]) -> Option<Vec<u8>> {
        None
    }

    // ---------------------------------------------------------------------------------------
    // Templates
    // ---------------------------------------------------------------------------------------

    pub(super) fn context(&self, extra: BTreeMap<&'static str, Value>) -> Value {
        let mut m = self.ctx.base_context();
        m.insert("facts", self.facts_v.clone());
        m.insert("data", self.data_v.clone());
        let env: IndexMap<&str, &str> = self
            .vars
            .values()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        m.insert("env", to_value(&env));
        m.insert("cwd", Value::from(self.cwd()));
        m.insert("drive", Value::from(self.drive.to_string()));
        m.insert("status", Value::from(self.status));
        m.insert("tty", Value::from(self.tty));
        m.extend(extra);
        Value::from(m)
    }

    fn render_inline(&self, src: &str, extra: BTreeMap<&'static str, Value>) -> Option<String> {
        let ctx = self.context(extra);
        match self.d.templates.render_inline(src, &ctx) {
            Ok(s) => Some(s),
            Err(e) => {
                self.ctx.render_anomaly(&e.to_string());
                None
            }
        }
    }

    /// A dialect text by `<cmd>.<key>` then `<key>`, rendered.
    pub(super) fn text(
        &self,
        cmd: &str,
        key: &str,
        extra: BTreeMap<&'static str, Value>,
    ) -> Option<String> {
        self.d.text(cmd, key)?;
        // The line pays for it: the template sees every variable. A line that is over says
        // nothing more.
        if !self.pay_context() {
            return Some(String::new());
        }
        self.render_text(cmd, key, extra)
    }

    /// Charges what [`Self::context`] copies; false when the line must stop.
    pub(super) fn pay_context(&self) -> bool {
        let env = self.vars.values().map(|(k, v)| k.len() + v.len()).sum();
        self.ctx.meter.work(64 + env as u64 / 16) && self.ctx.meter.build(env)
    }

    /// [`Self::text`] outside a line's budget: what ends an exhausted line.
    fn render_text(
        &self,
        cmd: &str,
        key: &str,
        extra: BTreeMap<&'static str, Value>,
    ) -> Option<String> {
        let src = self.d.text(cmd, key)?;
        let mut extra = extra;
        extra
            .entry("cmd")
            .or_insert_with(|| Value::from(cmd.to_owned()));
        self.render_inline(src, extra)
    }

    /// Appends a text to standard output; a missing text makes the answer a miss.
    pub(super) fn say(
        &self,
        r: &mut Res,
        cmd: &str,
        key: &str,
        extra: BTreeMap<&'static str, Value>,
    ) {
        match self.text(cmd, key, extra) {
            Some(t) => r.stdout.extend_from_slice(t.as_bytes()),
            None => {
                if r.missing.is_none() {
                    r.missing = Some(MissReason::MissingText {
                        key: format!("{cmd}.{key}"),
                    });
                }
            }
        }
    }

    /// Appends an error text to standard error and sets the status.
    pub(super) fn fail(
        &self,
        r: &mut Res,
        cmd: &str,
        key: &str,
        extra: BTreeMap<&'static str, Value>,
        default_status: i32,
    ) {
        match self.text(cmd, key, extra) {
            Some(t) => r.stderr.extend_from_slice(t.as_bytes()),
            None => {
                if r.missing.is_none() {
                    r.missing = Some(MissReason::MissingText {
                        key: format!("{cmd}.{key}"),
                    });
                }
            }
        }
        r.status = self.d.status(cmd, key).unwrap_or(default_status);
    }

    /// Error about a path (`path` in the text context).
    pub(super) fn fail_path(&self, r: &mut Res, cmd: &str, key: &str, path: &str, st: i32) {
        let mut x = BTreeMap::new();
        x.insert("path", Value::from(path.to_owned()));
        self.fail(r, cmd, key, x, st);
    }

    pub(super) fn opt_bool(&self, cmd: &str, key: &str) -> bool {
        self.d
            .option(cmd, key)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    }

    pub(super) fn opt_str(&self, cmd: &str, key: &str) -> Option<String> {
        self.d
            .option(cmd, key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    }

    // ---------------------------------------------------------------------------------------
    // Variables
    // ---------------------------------------------------------------------------------------

    /// A variable, including the dynamic ones (`CD`, `ERRORLEVEL`, `RANDOM`, `DATE`, `TIME`,
    /// `CMDCMDLINE`) when not set explicitly.
    pub(super) fn get_var(&self, name: &str) -> Option<String> {
        let upper = name.to_ascii_uppercase();
        if let Some((_, v)) = self.vars.get(&upper) {
            return Some(v.clone());
        }
        match upper.as_str() {
            "CD" => Some(self.cwd()),
            "ERRORLEVEL" => Some(self.status.to_string()),
            "RANDOM" => {
                let r = u16::from_le_bytes(rsh_base::random_array::<2>(self.ctx.env.as_ref()));
                Some((r & 0x7fff).to_string())
            }
            "DATE" | "TIME" => {
                let key = if upper == "DATE" {
                    "date_format"
                } else {
                    "time_format"
                };
                let fmt = self.opt_str("", key)?;
                Some(self.format_time(self.ctx.now_secs(), &fmt))
            }
            "CMDCMDLINE" => self.opt_str("", "cmdcmdline"),
            "CMDEXTVERSION" => self.opt_str("", "cmdextversion"),
            _ => None,
        }
    }

    /// `time` in the persona's time zone.
    pub(super) fn format_time(&self, time: i64, format: &str) -> String {
        let fact = |k: &str| self.persona.facts.get(k);
        let off = fact("tz_offset")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let tz = fact("tz_name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("UTC");
        crate::timefmt::strftime(time, format, off, tz, &self.d.dialect.locale)
    }

    /// The attributes of an entry; a file the filesystem stores none for has the archive
    /// attribute.
    pub(super) fn attributes_of(&self, m: &FileMeta) -> u32 {
        m.attributes.unwrap_or(if m.kind == FileKind::Dir {
            0
        } else {
            attribute::ARCHIVE
        })
    }

    pub(super) fn anomaly(&self, kind: &str, detail: String) {
        self.ctx.emit(ShellEvent::Anomaly {
            kind: kind.to_owned(),
            detail,
        });
    }

    /// `cmd /c`, `call`, `start` or a batch file nested past the limit: reported, and the
    /// command fails with the dialect's text (`nesting_limit`, else that of a line that used
    /// up a budget).
    pub(super) fn nesting_refused(&mut self, what: &str) -> Res {
        self.anomaly("nesting_limit", what.to_owned());
        let key = if self.d.text("", "nesting_limit").is_some() {
            "nesting_limit"
        } else {
            "exhausted"
        };
        let mut r = Res::default();
        self.fail(&mut r, "", key, BTreeMap::new(), 1);
        self.status = r.status;
        r
    }

    /// [`Self::nesting_refused`] for a caller that returns output.
    pub(super) fn refused_output(&mut self, what: &str) -> Out {
        let r = self.nesting_refused(what);
        let mut out = Out::default();
        out.push(
            Stream::Stderr,
            r.stderr,
            0,
            self.ctx.limits.max_output_bytes,
        );
        out
    }

    /// Charges work to the line (see [`crate::meter`]); once it is used up the line stops.
    pub(super) fn charge(&mut self, work: u64) -> bool {
        let ok = self.ctx.meter.work(work);
        self.stop |= !ok;
        ok
    }

    /// Charges bytes about to be built; once over the bound the line stops.
    pub(super) fn charge_bytes(&mut self, n: usize) -> bool {
        let ok = self.ctx.meter.build(n);
        self.stop |= !ok;
        ok
    }

    /// Whether the line must end here.
    pub(super) fn halted(&self) -> bool {
        self.stop || self.logout || self.ctx.meter.exhausted().is_some()
    }

    /// Takes one command from the line's budget; `false` once it is used up.
    pub(super) fn spend(&mut self) -> bool {
        if !self.charge(256) {
            return false;
        }
        if self.budget == 0 {
            self.end_command_budget();
            return false;
        }
        self.budget -= 1;
        true
    }

    /// The line has run all the commands it may: it ends here, with one anomaly.
    fn end_command_budget(&mut self) {
        self.stop = true;
        self.budget = 0;
        if !self.budget_reported {
            self.budget_reported = true;
            self.anomaly(
                "command_budget",
                format!("{} commands", self.ctx.limits.max_script_commands),
            );
        }
    }

    /// Takes one download from the line's allowance; without one left the line ends.
    pub(super) fn may_fetch(&mut self) -> bool {
        let max = self.ctx.limits.max_fetches_per_line;
        if self.fetches >= max {
            self.stop = true;
            self.budget = 0;
            if !self.budget_reported {
                self.budget_reported = true;
                self.anomaly("fetch_budget", format!("{max} downloads"));
            }
            return false;
        }
        self.fetches += 1;
        true
    }

    /// Sets (empty value: removes) a variable. New names beyond `max_variables`, and values
    /// that would take the variables past `max_variable_memory`, are dropped.
    pub(super) fn set_var(&mut self, name: &str, value: &str) {
        let upper = name.to_ascii_uppercase();
        if value.is_empty() {
            if self.vars.contains_key(&upper) {
                Arc::make_mut(&mut self.vars).shift_remove(&upper);
            }
            return;
        }
        let mut value = value.to_owned();
        let max = self.ctx.limits.max_variable_bytes;
        if value.len() > max {
            let mut cut = max;
            while cut > 0 && !value.is_char_boundary(cut) {
                cut -= 1;
            }
            value.truncate(cut);
        }
        self.ctx
            .meter
            .work(value.len() as u64 / 16 + self.vars.len() as u64);
        let held: usize = self
            .vars
            .iter()
            .filter(|(k, _)| **k != upper)
            .map(|(k, (_, v))| k.len().saturating_add(v.len()))
            .sum();
        let full = held.saturating_add(upper.len()).saturating_add(value.len())
            > self.ctx.limits.max_variable_memory;
        if full
            || (!self.vars.contains_key(&upper) && self.vars.len() >= self.ctx.limits.max_variables)
        {
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "variable_limit".into(),
                detail: name.chars().take(64).collect(),
            });
            return;
        }
        let vars = Arc::make_mut(&mut self.vars);
        match vars.get_mut(&upper) {
            Some(e) => e.1 = value,
            None => {
                vars.insert(upper, (name.to_owned(), value));
            }
        }
    }

    pub(super) fn snapshot(&self) -> Snapshot {
        Snapshot {
            vars: self.vars.clone(),
            cwds: self.cwds.clone(),
            drive: self.drive,
            delayed: self.delayed,
            echo_on: self.echo_on,
            pushed: self.pushed.clone(),
        }
    }

    pub(super) fn restore(&mut self, s: Snapshot) {
        self.vars = s.vars;
        self.cwds = s.cwds;
        self.drive = s.drive;
        self.delayed = s.delayed;
        self.echo_on = s.echo_on;
        self.pushed = s.pushed;
    }

    fn expand_with(&self, text: &str, delim: char) -> String {
        // Each use of a variable copies and may rewrite its whole value.
        let lookup = |n: &str| {
            let v = self.get_var(n)?;
            self.ctx.meter.build(v.len()).then_some(v)
        };
        let max = self.expansion_max();
        self.ctx.meter.work(text.len() as u64);
        let out = parse::expand(text, delim, &lookup, max);
        if out.len() > text.len() {
            self.ctx.meter.build(out.len() - text.len());
        }
        out
    }

    /// The longest text an expansion produces.
    pub(super) fn expansion_max(&self) -> usize {
        self.ctx
            .limits
            .max_line_bytes
            .saturating_mul(4)
            .max(self.ctx.limits.max_variable_bytes)
    }

    pub(super) fn expand_percent(&self, text: &str) -> String {
        self.expand_with(text, '%')
    }

    pub(super) fn expand_delayed(&self, text: &str) -> String {
        if self.delayed {
            self.expand_with(text, '!')
        } else {
            text.to_owned()
        }
    }

    // ---------------------------------------------------------------------------------------
    // Paths
    // ---------------------------------------------------------------------------------------

    /// Parses a Windows path against the current drive and directories.
    pub(super) fn parse_win(&self, p: &str) -> Result<WinPath, FsError> {
        let p = p.replace('"', "").replace('/', "\\");
        let p = p.trim();
        if p.is_empty() {
            return Err(FsError::Invalid);
        }
        if p.starts_with("\\\\") {
            return Err(FsError::NotFound);
        }
        let mut chars = p.chars();
        let (drive, rest) = match (chars.next(), chars.next()) {
            (Some(c), Some(':')) if c.is_ascii_alphabetic() => {
                (c.to_ascii_uppercase(), p.get(2..).unwrap_or_default())
            }
            _ => (self.drive, p),
        };
        let mut comps = if rest.starts_with('\\') {
            Vec::new()
        } else {
            self.cwds.get(&drive).cloned().unwrap_or_default()
        };
        let lim = &self.ctx.limits;
        for c in rest.split('\\') {
            match c {
                "" | "." => {}
                ".." => {
                    comps.pop();
                }
                name => {
                    // Windows drops trailing dots and spaces of a component.
                    let name = name.trim_end_matches([' ', '.']);
                    if name.is_empty() {
                        continue;
                    }
                    if name.len() > lim.max_name_bytes || comps.len() >= lim.max_path_depth {
                        return Err(FsError::Invalid);
                    }
                    if name.contains([':', '<', '>', '|']) {
                        return Err(FsError::Invalid);
                    }
                    comps.push(name.to_owned());
                }
            }
        }
        Ok(WinPath { drive, comps })
    }

    /// The virtual path of `wp`, with each existing component in its stored case.
    ///
    /// Names are looked up without regard to case, so every component lists a directory.
    pub(super) fn locate(&self, wp: &WinPath) -> Result<(VPath, WinPath), FsError> {
        let mut v = self
            .d
            .drive_root(wp.drive)
            .ok_or(FsError::NotFound)?
            .clone();
        let mut shown = Vec::with_capacity(wp.comps.len());
        let mut exists = true;
        for c in &wp.comps {
            let mut name = c.clone();
            if exists {
                match self.listed(&v) {
                    Ok(entries) => match entries.iter().find(|e| e.name.eq_ignore_ascii_case(c)) {
                        Some(e) => name = e.name.clone(),
                        None => exists = false,
                    },
                    Err(_) => exists = false,
                }
            }
            v = v.join(&name);
            shown.push(name);
        }
        Ok((
            v,
            WinPath {
                drive: wp.drive,
                comps: shown,
            },
        ))
    }

    /// Lists a directory, paid for by the entry. A line that is over lists nothing more.
    fn listed(&self, dir: &VPath) -> Result<Vec<DirEntry>, FsError> {
        if self.ctx.meter.exhausted().is_some() {
            return Err(FsError::NotFound);
        }
        let entries = self.fs.read_dir(dir)?;
        self.ctx.meter.work(16 + entries.len() as u64);
        Ok(entries)
    }

    /// Parses and locates.
    pub(super) fn resolve(&self, p: &str) -> Result<(VPath, WinPath), FsError> {
        let wp = self.parse_win(p)?;
        self.locate(&wp)
    }

    /// Entries of a directory matching a wildcard pattern, sorted case-insensitively.
    pub(super) fn matches_in(
        &self,
        dir: &WinPath,
        pattern: &str,
    ) -> Result<Vec<(String, FileMeta)>, FsError> {
        let (vp, _) = self.locate(dir)?;
        let entries = self.listed(&vp)?;
        let mut v: Vec<(String, FileMeta)> = entries
            .into_iter()
            .filter(|e| wild_match(pattern, &e.name))
            .take(self.ctx.limits.max_glob_matches)
            .map(|e| {
                let m = self.fs.stat(&vp.join(&e.name)).unwrap_or(e.meta);
                (e.name, m)
            })
            .collect();
        // Each match was looked at, and is about to be shown or changed.
        self.ctx.meter.work(v.len() as u64 * 32);
        v.sort_by_key(|(n, _)| n.to_lowercase());
        Ok(v)
    }

    /// Operand → matching files (with wildcards) or the one path. Each item: the path as
    /// to display, its virtual path and metadata (`None` when it does not exist).
    pub(super) fn expand_operand(
        &self,
        op: &str,
    ) -> Result<Vec<(WinPath, VPath, Option<FileMeta>)>, FsError> {
        let wp = self.parse_win(op)?;
        let last = wp.name().unwrap_or_default().to_owned();
        if has_wildcard(&last) {
            let dir = wp.parent();
            let (dir_vp, shown_dir) = self.locate(&dir)?;
            // The names are as the directory lists them: no need to look each one up.
            return Ok(self
                .matches_in(&dir, &last)?
                .into_iter()
                .map(|(name, m)| (shown_dir.join(&name), dir_vp.join(&name), Some(m)))
                .collect());
        }
        let (vp, shown) = self.locate(&wp)?;
        let m = self.fs.stat(&vp).ok();
        Ok(vec![(shown, vp, m)])
    }

    pub(super) fn creator(&self, mode: u32) -> Creator {
        Creator {
            uid: self.persona.uid,
            gid: self.persona.gid,
            mode,
            now: self.ctx.now_secs(),
        }
    }

    pub(super) fn read_file(&self, vp: &VPath) -> Result<Vec<u8>, FsError> {
        let max = self.ctx.limits.max_file_bytes;
        let size = self
            .fs
            .stat(vp)
            .map_or(0, |m| usize::try_from(m.size).map_or(max, |n| n.min(max)));
        if !self.ctx.meter.build(size) {
            return Err(FsError::TooLarge);
        }
        let data = self.fs.read(vp, max)?;
        self.ctx.meter.work(data.len() as u64 / 64);
        self.ctx.emit(ShellEvent::FileRead {
            path: vp.to_string(),
            bytes: data.len() as u64,
        });
        Ok(data)
    }

    pub(super) fn write_file(
        &mut self,
        vp: &VPath,
        data: &[u8],
        append: bool,
        cause: WriteCause,
    ) -> Result<(), FsError> {
        let max = self.ctx.limits.max_file_bytes;
        if data.len() > max || self.ctx.meter.exhausted().is_some() {
            return Err(FsError::TooLarge);
        }
        let who = self.creator(0o644);
        self.ctx.meter.work(data.len() as u64 / 64);
        let written = if append {
            self.fs.append(vp, data, max, who)?
        } else {
            self.fs.write(vp, data, false, who)?;
            Appended {
                size: data.len() as u64,
                sha256: Some(Sha256::digest(data).into()),
            }
        };
        self.ctx.report_write(vp.to_string(), written, cause);
        Ok(())
    }

    /// The dialect key of a filesystem error (`file` selects `file_not_found` over
    /// `path_not_found`).
    pub(super) fn err_key(e: FsError, file: bool) -> &'static str {
        match e {
            FsError::NotFound if file => "file_not_found",
            FsError::NotFound => "path_not_found",
            FsError::NotADirectory => "invalid_directory",
            FsError::IsADirectory | FsError::PermissionDenied | FsError::ReadOnly => {
                "access_denied"
            }
            FsError::Exists => "already_exists",
            FsError::NotEmpty => "directory_not_empty",
            FsError::NoSpace | FsError::TooLarge => "disk_full",
            FsError::Loop | FsError::Invalid => "invalid_name",
        }
    }

    // ---------------------------------------------------------------------------------------
    // Lines
    // ---------------------------------------------------------------------------------------

    /// Runs one command line.
    pub async fn execute(&mut self, raw: &[u8], io: &mut dyn Interaction) -> Response {
        self.live = Response::default();
        self.capture = 0;
        self.level = 0;
        self.contexts = 0;
        self.batch.clear();
        self.flow = None;
        let seq = self.ctx.seq();
        self.line = raw.to_vec();
        self.budget = self.ctx.limits.max_script_commands;
        self.budget_reported = false;
        self.fetches = 0;
        self.truncation_reported = false;
        self.stop = false;
        self.source = None;
        self.depth = 0;
        self.ctx.meter.begin_line();
        self.ctx.meter.work(raw.len() as u64);
        let text = String::from_utf8_lossy(raw).into_owned();
        let expanded = self.expand_percent(&text);
        let parsed = parse::parse(
            &expanded,
            self.ctx.limits.max_syntax_depth,
            self.ctx.limits.max_commands_per_line,
        );
        let summary = match &parsed {
            Ok(node) => {
                let mut v = Vec::new();
                summarize(node, &mut v);
                ParsedLine::Shell {
                    commands: v,
                    error: None,
                }
            }
            Err(e) => ParsedLine::Shell {
                commands: Vec::new(),
                error: Some(e.to_string()),
            },
        };
        self.ctx.emit(ShellEvent::CommandLine {
            seq,
            raw: RawText::from_bytes(raw),
            parsed: summary,
            context: self.cwd(),
        });
        let out = match parsed {
            Ok(node) => self.run_node(&node, None, io).await,
            Err(e) => self.syntax_error(&e).await,
        };
        self.keep(out);
        let mut resp = std::mem::take(&mut self.live);
        if let Some(what) = self.ctx.meter.exhausted() {
            self.end_exhausted(what, &mut resp);
        } else if self.budget_reported {
            self.say_exhausted(&mut resp);
        }
        if let Some(s) = self.source {
            resp.degrade_to(s);
        }
        resp.exit_status = self.status;
        resp.logout = self.logout;
        resp
    }

    /// Ends a line that used up a budget: the dialect's status and text for an exhausted
    /// shell and one anomaly. The session goes on unless its own total is spent.
    fn end_exhausted(&mut self, what: Exhausted, resp: &mut Response) {
        let cost = self.ctx.meter.line_cost();
        self.anomaly(
            what.name(),
            format!("work {}, bytes {}", cost.work, cost.memory),
        );
        self.say_exhausted(resp);
        if what == Exhausted::Session {
            self.logout = true;
        }
    }

    /// The status and text of a line that used up a budget.
    fn say_exhausted(&mut self, resp: &mut Response) {
        self.status = self.d.status("", "exhausted").unwrap_or(1);
        if let Some(t) = self.render_text("", "exhausted", BTreeMap::new()) {
            let t = if self.tty {
                t.into_bytes()
            } else {
                self.translate(t.as_bytes())
            };
            resp.push(Stream::Stderr, &t, 0, self.ctx.limits.max_output_bytes);
        }
        self.flow = None;
    }

    /// Adds console output to the answer.
    /// One anomaly for a line whose output was cut.
    pub(super) fn note_cut(&mut self) {
        if !self.truncation_reported {
            self.truncation_reported = true;
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "output_truncated".to_owned(),
                detail: format!("{} bytes", self.ctx.limits.max_output_bytes),
            });
        }
    }

    fn keep(&mut self, out: Out) {
        let max = self.ctx.limits.max_output_bytes;
        if out.cut {
            self.note_cut();
        }
        for (s, b, d) in out.chunks {
            let b = if self.tty { b } else { self.translate(&b) };
            if !self.live.push(s, &b, d, max) {
                self.note_cut();
                break;
            }
        }
    }

    /// Sends console output on while the line is still running, so that it precedes later
    /// prompts and delays, and so that the interrupt key stops the line. Returns what is
    /// not console output yet (all of it while the output is consumed).
    pub(super) async fn show(&mut self, out: Out, io: &mut dyn Interaction) -> Out {
        if self.capture > 0 || out.chunks.is_empty() {
            return out;
        }
        self.keep(out);
        let pending = self.live.unflushed();
        if pending.is_empty() {
            return Out::default();
        }
        match io.flush(pending).await {
            FlushResult::Kept => {}
            FlushResult::Written => self.live.flushed = self.live.chunks.len(),
            FlushResult::Interrupted => {
                self.live.flushed = self.live.chunks.len();
                self.stop = true;
                self.status = self.d.status("", "interrupted").unwrap_or(1);
                self.ctx.emit(ShellEvent::Signal {
                    kind: SignalKind::Interrupt,
                });
            }
        }
        Out::default()
    }

    /// `\n` → the dialect's line end.
    fn translate(&self, b: &[u8]) -> Vec<u8> {
        let nl = self.d.dialect.newline.as_bytes();
        if nl == b"\n" {
            return b.to_vec();
        }
        let mut out = Vec::with_capacity(b.len());
        let mut prev = 0u8;
        for &c in b {
            if c == b'\n' && prev != b'\r' {
                out.extend_from_slice(nl);
            } else {
                out.push(c);
            }
            prev = c;
        }
        out
    }

    pub(super) async fn syntax_error(&mut self, e: &ParseError) -> Out {
        let mut r = Res::default();
        match e {
            ParseError::Syntax { key, token } => {
                let mut x = BTreeMap::new();
                x.insert("token", Value::from(token.clone()));
                self.fail(&mut r, "", key, x, 1);
                if r.missing.is_some() {
                    r.missing = Some(MissReason::UnsupportedSyntax {
                        construct: (*key).to_owned(),
                    });
                }
            }
            ParseError::Limit => {
                r = self.nesting_refused("cmd line");
                r.missing = Some(MissReason::UnsupportedSyntax {
                    construct: "limit".into(),
                });
            }
        }
        if let Some(reason) = r.missing.take() {
            self.resolve_miss(&mut r, reason, Vec::new(), None).await;
        }
        self.status = r.status;
        let max = self.ctx.limits.max_output_bytes;
        let mut out = Out::default();
        out.push(Stream::Stdout, r.stdout, 0, max);
        out.push(Stream::Stderr, r.stderr, 0, max);
        out
    }

    /// Asks the miss hook. The default answer keeps what the engine produced.
    pub(super) async fn resolve_miss(
        &mut self,
        r: &mut Res,
        reason: MissReason,
        words: Vec<String>,
        stdin: Option<&[u8]>,
    ) {
        let mut default = r.stderr.clone();
        default.extend_from_slice(&r.stdout);
        let mut mc = self.ctx.miss_context(
            EngineKind::Cmd,
            &self.d.dialect.name,
            &self.cwd(),
            &self.line,
            words,
            reason,
            String::from_utf8_lossy(&default).into_owned(),
        );
        mc.stdin =
            stdin.map(|s| RawText::from_bytes(s.get(..s.len().min(65_536)).unwrap_or_default()));
        let a = self.ctx.miss(mc).await;
        if a.source != ResponseSource::Degraded {
            r.stdout = a.bytes;
            r.stderr.clear();
            r.status = a.exit_status;
        }
        self.note_source(a.source);
    }

    pub(super) fn note_source(&mut self, s: ResponseSource) {
        let rank = |s: ResponseSource| match s {
            ResponseSource::Degraded => 3,
            ResponseSource::Synthetic => 2,
            _ => 1,
        };
        if self.source.is_none_or(|cur| rank(s) > rank(cur)) {
            self.source = Some(s);
        }
    }

    /// Runs a command text in a child `cmd` (`cmd /c`, `for /f ('…')`): expanded again,
    /// with the environment, directories and expansion mode restored afterwards.
    pub(super) async fn run_child(
        &mut self,
        text: &str,
        delayed: Option<bool>,
        io: &mut dyn Interaction,
    ) -> Out {
        if self.depth >= self.ctx.limits.max_nesting {
            return self.refused_output("cmd");
        }
        let saved = self.snapshot();
        if let Some(d) = delayed {
            self.delayed = d;
        }
        let batch = std::mem::take(&mut self.batch);
        let flow = self.flow.take();
        self.depth += 1;
        self.capture += 1;
        self.charge(64 + text.len() as u64);
        let expanded = self.expand_percent(text);
        let out = match parse::parse(
            &expanded,
            self.ctx.limits.max_syntax_depth,
            self.ctx.limits.max_commands_per_line,
        ) {
            Ok(node) => self.run_node(&node, None, io).await,
            Err(e) => self.syntax_error(&e).await,
        };
        self.depth -= 1;
        self.capture -= 1;
        self.batch = batch;
        self.flow = flow;
        self.restore(saved);
        self.logout = false;
        self.stop = self.budget == 0;
        out
    }

    // ---------------------------------------------------------------------------------------
    // Execution
    // ---------------------------------------------------------------------------------------

    pub(super) fn run_node<'a>(
        &'a mut self,
        node: &'a Node,
        stdin: Option<Vec<u8>>,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Out> {
        Box::pin(async move {
            let max = self.ctx.limits.max_output_bytes;
            let mut out = Out::default();
            // Parsing bounds the nesting of one line; this bounds it across `call`s.
            if self.level >= self.ctx.limits.max_call_depth.saturating_mul(2) {
                return self.refused_output("cmd");
            }
            self.level += 1;
            'chains: for chain in &node.0 {
                for (join, pipe) in chain {
                    let run = match join {
                        Join::First => true,
                        Join::And => self.succeeded,
                        Join::Or => !self.succeeded,
                    };
                    if !run {
                        continue;
                    }
                    if !self.charge_bytes(stdin.as_ref().map_or(0, Vec::len)) {
                        break 'chains;
                    }
                    let o = Box::pin(self.run_pipeline(pipe, stdin.clone(), io)).await;
                    let o = self.show(o, io).await;
                    out.extend(o, max);
                    if self.halted() || self.flow.is_some() {
                        break 'chains;
                    }
                }
            }
            self.level = self.level.saturating_sub(1);
            out
        })
    }

    async fn run_pipeline(
        &mut self,
        pipe: &[Cmd],
        stdin: Option<Vec<u8>>,
        io: &mut dyn Interaction,
    ) -> Out {
        let max = self.ctx.limits.max_output_bytes;
        let mut out = Out::default();
        let mut data = stdin;
        let last = pipe.len().saturating_sub(1);
        // Each side of a pipe runs in a child processor: nothing it changes remains.
        let piped = pipe.len() > 1;
        self.capture += usize::from(piped);
        for (i, cmd) in pipe.iter().enumerate() {
            let saved = piped.then(|| self.snapshot());
            let mut o = Box::pin(self.run_cmd(cmd, data.take(), io)).await;
            if let Some(s) = saved {
                self.restore(s);
                self.logout = false;
                self.flow = None;
            }
            if i < last {
                data = Some(o.take_stdout());
            }
            out.extend(o, max);
            if self.halted() || self.flow.is_some() {
                break;
            }
        }
        self.capture -= usize::from(piped);
        out
    }

    async fn run_cmd(
        &mut self,
        cmd: &Cmd,
        stdin: Option<Vec<u8>>,
        io: &mut dyn Interaction,
    ) -> Out {
        match cmd {
            Cmd::Empty => Out::default(),
            Cmd::Simple { text, redirs } => {
                if !self.spend() {
                    return Out::default();
                }
                self.ctx.meter.give_turn().await;
                let text = self.expand_delayed(text);
                let (stdin, err) = self.input_redirect(redirs, stdin);
                if let Some(o) = err {
                    self.succeeded = false;
                    return o;
                }
                let sinks = match self.open_redirs(redirs) {
                    Ok(s) => s,
                    Err(o) => {
                        self.succeeded = false;
                        return o;
                    }
                };
                let redirected = usize::from(sinks.is_some());
                self.capture += redirected;
                // Commands run inside (`if`, `for`, `call`) say how they ended.
                self.succeeded = true;
                let r = self.run_simple(&text, stdin, io).await;
                self.capture -= redirected;
                if !(r.kept && r.status == self.status) {
                    self.succeeded = r.status == 0;
                }
                self.status = r.status;
                let max = self.ctx.limits.max_output_bytes;
                let mut out = Out::default();
                // What a command wrote counts against the line like everything it built.
                if !self.charge_bytes(r.stdout.len().saturating_add(r.stderr.len())) {
                    return out;
                }
                out.push(Stream::Stdout, r.stdout, r.delay_ms, max);
                out.push(Stream::Stderr, r.stderr, 0, max);
                self.apply_redirs(out, sinks)
            }
            Cmd::Group(node, redirs) => {
                let (stdin, err) = self.input_redirect(redirs, stdin);
                if let Some(o) = err {
                    self.succeeded = false;
                    return o;
                }
                let sinks = match self.open_redirs(redirs) {
                    Ok(s) => s,
                    Err(o) => {
                        self.succeeded = false;
                        return o;
                    }
                };
                let redirected = usize::from(sinks.is_some());
                self.capture += redirected;
                let o = self.run_node(node, stdin, io).await;
                self.capture -= redirected;
                self.apply_redirs(o, sinks)
            }
            Cmd::If(i) => Box::pin(self.run_if(i, stdin, io)).await,
            Cmd::For(f) => Box::pin(self.run_for(f, io)).await,
        }
    }

    /// Applies `< file`: the new standard input, or the error output.
    fn input_redirect(
        &mut self,
        redirs: &[parse::Redir],
        stdin: Option<Vec<u8>>,
    ) -> (Option<Vec<u8>>, Option<Out>) {
        let mut stdin = stdin;
        for r in redirs.iter().filter(|r| r.fd == 0) {
            let Target::Path(p) = &r.target else {
                continue;
            };
            if is_nul(p) {
                stdin = Some(Vec::new());
                continue;
            }
            let got = self.resolve(p).and_then(|(vp, _)| self.read_file(&vp));
            match got {
                Ok(d) => stdin = Some(d),
                Err(e) => {
                    let mut res = Res::default();
                    self.fail_path(&mut res, "", Self::err_key(e, true), p, 1);
                    self.status = res.status;
                    let mut o = Out::default();
                    o.push(
                        Stream::Stderr,
                        res.stderr,
                        0,
                        self.ctx.limits.max_output_bytes,
                    );
                    return (None, Some(o));
                }
            }
        }
        (stdin, None)
    }

    /// Reads `>`, `>>`, `2>`, `2>&1`, `nul`, `con` and creates or truncates the target
    /// files, before the command runs: it sees them, and does not run if one cannot be
    /// opened. `Ok(None)` when no output is redirected.
    fn open_redirs(&mut self, redirs: &[parse::Redir]) -> Result<Option<Sinks>, Out> {
        if redirs.iter().all(|r| r.fd == 0) {
            return Ok(None);
        }
        let mut sinks = Sinks {
            dest: [
                Dest::Console(Stream::Stdout),
                Dest::Console(Stream::Stdout),
                Dest::Console(Stream::Stderr),
            ],
            files: Vec::new(),
        };
        for r in redirs.iter().filter(|r| r.fd != 0) {
            let fd = usize::from(r.fd.min(2));
            let d = match &r.target {
                Target::Fd(n) => sinks
                    .dest
                    .get(usize::from((*n).min(2)))
                    .cloned()
                    .unwrap_or(Dest::Null),
                Target::Path(p) if is_nul(p) => Dest::Null,
                Target::Path(p) if is_con(p) => Dest::Console(Stream::Stdout),
                Target::Path(p) => {
                    let opened = self.resolve(p).and_then(|(vp, _)| {
                        // Replacing needs a plain file; appending only a writable one.
                        if let Ok(m) = self.fs.stat(&vp)
                            && m.kind == FileKind::File
                            && (self.read_only(&m) || (!r.append && !self.visible(&m)))
                        {
                            return Err(FsError::PermissionDenied);
                        }
                        let who = self.creator(0o644);
                        self.fs.write(&vp, &[], r.append, who)?;
                        Ok(vp)
                    });
                    match opened {
                        Ok(vp) => match sinks.files.iter().position(|(f, _)| *f == vp) {
                            Some(i) => Dest::File(i),
                            None => {
                                sinks.files.push((vp, p.clone()));
                                Dest::File(sinks.files.len() - 1)
                            }
                        },
                        Err(e) => return Err(self.redirect_error(e, p)),
                    }
                }
            };
            if let Some(slot) = sinks.dest.get_mut(fd) {
                *slot = d;
            }
        }
        Ok(Some(sinks))
    }

    fn redirect_error(&mut self, e: FsError, path: &str) -> Out {
        let mut res = Res::default();
        self.fail_path(&mut res, "", Self::err_key(e, false), path, 1);
        self.status = res.status;
        let mut out = Out::default();
        out.push(
            Stream::Stderr,
            res.stderr,
            0,
            self.ctx.limits.max_output_bytes,
        );
        out
    }

    /// Routes a command's output to the opened redirections.
    fn apply_redirs(&mut self, out: Out, sinks: Option<Sinks>) -> Out {
        let Some(sinks) = sinks else {
            return out;
        };
        let max = self.ctx.limits.max_output_bytes;
        let mut data: Vec<Vec<u8>> = vec![Vec::new(); sinks.files.len()];
        let mut console = Out::default();
        // What goes to a file was bounded on the way too.
        if out.cut {
            self.note_cut();
        }
        for (s, b, delay) in out.chunks {
            let fd = if s == Stream::Stdout { 1 } else { 2 };
            match sinks.dest.get(fd).cloned().unwrap_or(Dest::Null) {
                // `2>&1` makes errors part of standard output (pipes see them).
                Dest::Console(t) => console.push(t, b, delay, max),
                Dest::Null => {
                    if delay > 0 {
                        console.push(s, Vec::new(), delay, max);
                    }
                }
                Dest::File(i) => {
                    if let Some(f) = data.get_mut(i) {
                        let room = self.ctx.limits.max_file_bytes.saturating_sub(f.len());
                        f.extend(b.into_iter().take(room));
                    }
                    if delay > 0 {
                        console.push(s, Vec::new(), delay, max);
                    }
                }
            }
        }
        for ((vp, p), data) in sinks.files.into_iter().zip(data) {
            if let Err(e) = self.write_file(&vp, &data, true, WriteCause::Redirect) {
                let err = self.redirect_error(e, &p);
                console.extend(err, max);
            }
        }
        console
    }

    /// One simple command (after delayed expansion).
    pub(super) fn run_simple<'a>(
        &'a mut self,
        text: &'a str,
        stdin: Option<Vec<u8>>,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Res> {
        Box::pin(async move {
            if text.trim().is_empty() {
                return Res::keep(self.status);
            }
            let known = |n: &str| self.command_key(n).is_some();
            let (name, rest) = parse::split_name(text, &known);
            let clean = name.replace('"', "");
            // `D:` switches drive.
            let mut ch = clean.chars();
            if let (Some(c), Some(':'), None) = (ch.next(), ch.next(), ch.next())
                && c.is_ascii_alphabetic()
                && rest.trim().is_empty()
            {
                return self.switch_drive(c);
            }
            let words: Vec<String> = std::iter::once(clean.clone())
                .chain(parse::split_args(&rest, false))
                .collect();
            let key = self.command_key(&clean);
            if !key.as_deref().is_some_and(|k| self.is_internal(k)) {
                // A file in the current directory or at the path given comes before a
                // command of the table; the files of `PATH` are what that table answers.
                let program = self
                    .find_program(&clean, key.is_some())
                    .filter(|p| key.is_none() || !self.in_path(&p.dir()));
                if let Some(p) = program {
                    let mut r = self.run_program(p, &clean, &rest, false, io).await;
                    if let Some(reason) = r.missing.take() {
                        self.resolve_miss(&mut r, reason, words, stdin.as_deref())
                            .await;
                    }
                    return r;
                }
                if has_path(&clean) {
                    let dir = self.parse_win(&clean).map(|w| w.parent()).ok();
                    if !key.is_some() || !dir.as_ref().is_some_and(|d| self.in_path(d)) {
                        self.report_missing_program(&clean, &rest);
                        return self.not_runnable(&clean, dir);
                    }
                }
            }
            let mut r = match key {
                Some(key) => match self.d.dialect.commands.get(&key).cloned() {
                    Some(CommandSpec::Builtin { implementation }) => {
                        let imp = implementation.unwrap_or_else(|| key.clone());
                        Box::pin(self.builtin(&imp, &key, &rest, stdin.clone(), io)).await
                    }
                    Some(CommandSpec::Template { variants, timing }) => {
                        self.template_cmd(&key, &rest, &variants, timing)
                    }
                    Some(CommandSpec::Alias { to }) => {
                        let line = format!("{}{}", to.join(" "), rest);
                        if self.depth >= self.ctx.limits.max_nesting {
                            self.nesting_refused("alias")
                        } else {
                            self.depth += 1;
                            let r = self.run_simple(&line, stdin.clone(), io).await;
                            self.depth -= 1;
                            r
                        }
                    }
                    Some(CommandSpec::Miss) | None => Res {
                        missing: Some(MissReason::NotCaptured),
                        ..Res::default()
                    },
                },
                None => {
                    let mut r = self.not_recognized(&clean);
                    if !self.d.dialect.commands_complete {
                        r.missing = Some(MissReason::UnknownCommand);
                    }
                    r
                }
            };
            if let Some(reason) = r.missing.take() {
                self.resolve_miss(&mut r, reason, words, stdin.as_deref())
                    .await;
            }
            r
        })
    }

    fn not_recognized(&self, name: &str) -> Res {
        let mut r = Res::default();
        let mut x = BTreeMap::new();
        x.insert("name", Value::from(name.to_owned()));
        if let Some(t) = self.text("", "not_recognized", x) {
            r.stderr = t.into_bytes();
        }
        r.status = self.d.status("", "not_recognized").unwrap_or(1);
        r
    }

    /// A path that leads to no program: its directory may be missing altogether.
    fn not_runnable(&mut self, name: &str, dir: Option<WinPath>) -> Res {
        let there = dir.is_some_and(|d| {
            self.locate(&d)
                .is_ok_and(|(vp, _)| self.fs.stat(&vp).is_ok_and(|m| m.kind == FileKind::Dir))
        });
        if there {
            return self.not_recognized(name);
        }
        let mut r = Res::default();
        self.fail_path(&mut r, "", "path_not_found", name, 1);
        r
    }

    /// Whether a command is part of `cmd` itself: no file can take its place.
    fn is_internal(&self, key: &str) -> bool {
        let imp = match self.d.dialect.commands.get(key) {
            Some(CommandSpec::Builtin { implementation }) => {
                implementation.as_deref().unwrap_or(key)
            }
            _ => return false,
        };
        INTERNAL.contains(&imp)
    }

    /// The dialect command a name invokes: lower case; for external commands also with a
    /// directory or an `.exe`/`.com` extension (`C:\Windows\System32\whoami.exe`).
    pub(super) fn command_key(&self, name: &str) -> Option<String> {
        let n = name.trim_matches('"').to_ascii_lowercase();
        if n.is_empty() {
            return None;
        }
        let cmds = &self.d.dialect.commands;
        if cmds.contains_key(&n) {
            return Some(n);
        }
        // Commands internal to cmd exist under their bare name only.
        let external = |k: &str| cmds.contains_key(k) && !self.is_internal(k);
        let base = n.rsplit(['\\', '/']).next().unwrap_or(&n);
        for ext in [".exe", ".com"] {
            if let Some(stem) = base.strip_suffix(ext)
                && external(stem)
            {
                return Some(stem.to_owned());
            }
        }
        if base != n && external(base) {
            return Some(base.to_owned());
        }
        None
    }

    fn switch_drive(&mut self, c: char) -> Res {
        let d = c.to_ascii_uppercase();
        if self.d.drive_root(d).is_none() {
            let mut r = Res::default();
            self.fail(&mut r, "", "drive_not_found", BTreeMap::new(), 1);
            return r;
        }
        let from = self.cwd();
        self.drive = d;
        self.cwds.entry(d).or_default();
        self.ctx.emit(ShellEvent::DirectoryChanged {
            from,
            to: self.cwd(),
        });
        Res::keep(self.status)
    }

    fn template_cmd(
        &mut self,
        name: &str,
        rest: &str,
        variants: &[crate::shell::Variant],
        timing: Option<crate::engine::Timing>,
    ) -> Res {
        let args = parse::split_args(rest, false);
        let joined = args.join(" ");
        let lower: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
        let chosen = variants.iter().find(|v| {
            let exact = v.args.as_ref().is_none_or(|a| {
                a.len() == lower.len()
                    && a.iter().zip(&lower).all(|(x, y)| x.eq_ignore_ascii_case(y))
            });
            let re = v
                .args_regex
                .as_ref()
                .is_none_or(|p| self.d.regexes.get(p).is_some_and(|r| r.is_match(&joined)));
            exact && re
        });
        let Some(v) = chosen else {
            return Res {
                missing: Some(MissReason::UnsupportedArguments),
                ..Res::default()
            };
        };
        let mut x = BTreeMap::new();
        x.insert("args", to_value(&args));
        x.insert("cmd", Value::from(name.to_owned()));
        if !self.pay_context() {
            return Res::status(v.status);
        }
        let ctx = self.context(x);
        match self.d.templates.render_named(&v.template, &ctx) {
            Ok(text) => {
                let mut r = Res::status(v.status);
                if v.stderr {
                    r.stderr = text.into_bytes();
                } else {
                    r.stdout = text.into_bytes();
                }
                if let Some(t) = v.timing.or(timing) {
                    r.delay_ms = t.draw(self.ctx.env.as_ref(), self.ctx.limits.max_delay_ms);
                }
                r
            }
            Err(e) => {
                self.ctx.render_anomaly(&e.to_string());
                Res {
                    missing: Some(MissReason::RenderFailed {
                        detail: e.to_string(),
                    }),
                    ..Res::default()
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // if and for
    // ---------------------------------------------------------------------------------------

    async fn run_if(&mut self, i: &IfCmd, stdin: Option<Vec<u8>>, io: &mut dyn Interaction) -> Out {
        let holds = match &i.cond {
            Cond::Exist(p) => {
                let p = self.expand_delayed(p);
                match self.expand_operand(&p) {
                    Ok(v) => v.iter().any(|(_, _, m)| m.is_some()),
                    Err(_) => false,
                }
            }
            Cond::Defined(v) => self.get_var(&self.expand_delayed(v)).is_some(),
            Cond::ErrorLevel(n) => {
                parse_int(&self.expand_delayed(n)).is_some_and(|n| i64::from(self.status) >= n)
            }
            Cond::Cmp(a, op, b) => {
                let (a, b) = (self.expand_delayed(a), self.expand_delayed(b));
                compare(&a, *op, &b, i.icase)
            }
        };
        if holds != i.not {
            self.run_node(&i.then, stdin, io).await
        } else if let Some(e) = &i.els {
            self.run_node(e, stdin, io).await
        } else {
            Out::default()
        }
    }

    async fn run_for(&mut self, f: &ForCmd, io: &mut dyn Interaction) -> Out {
        let max = self.ctx.limits.max_output_bytes;
        let mut out = Out::default();
        let mut endless = false;
        let set = self.expand_delayed(&f.set);
        let iterations: Vec<Vec<(char, String)>> = match &f.kind {
            ForKind::Plain | ForKind::Dirs => {
                let dirs = f.kind == ForKind::Dirs;
                let mut v = Vec::new();
                for item in split_set(&set) {
                    if has_wildcard(&item) {
                        for p in self.wild_items(&item, dirs) {
                            v.push(vec![(f.var, p)]);
                        }
                    } else if !dirs {
                        v.push(vec![(f.var, item)]);
                    }
                }
                v
            }
            ForKind::Recursive(root) => self.recursive_items(root.as_deref(), &set, f.var),
            ForKind::Range => {
                let nums: Vec<i64> = set
                    .split([',', ' ', '\t', ';'])
                    .filter(|s| !s.is_empty())
                    .filter_map(parse_int)
                    .collect();
                let (start, step, end) = (
                    nums.first().copied().unwrap_or(0),
                    nums.get(1).copied().unwrap_or(0),
                    nums.get(2).copied().unwrap_or(0),
                );
                let mut v = Vec::new();
                let mut x = start;
                let cap = self.budget.max(1);
                while (step >= 0 && x <= end) || (step < 0 && x >= end) {
                    endless = v.len() >= cap;
                    if endless || !self.charge(8) {
                        break;
                    }
                    v.push(vec![(f.var, x.to_string())]);
                    x = x.saturating_add(step);
                }
                v
            }
            ForKind::Lines(opts) => {
                let (items, err) = self.line_items(opts, &set, f.var, io).await;
                let err = self.show(err, io).await;
                out.extend(err, max);
                items
            }
        };
        for bindings in iterations {
            // Every iteration costs, whether or not its body runs a command.
            if self.halted() || self.flow.is_some() || !self.charge(64 + f.body.len() as u64 * 2) {
                break;
            }
            // A body of `rem` alone reaches no command that would give the turn.
            self.ctx.meter.give_turn().await;
            let (body, made) = {
                let modify = |v: &str, letters: &str| self.modify(v, letters);
                let mut fill = Fill {
                    bindings: &bindings,
                    modify: &modify,
                    left: self.expansion_max(),
                    made: 0,
                };
                (fill.node(&f.node), fill.made)
            };
            if !self.charge_bytes(made) {
                break;
            }
            let o = self.run_node(&body, None, io).await;
            out.extend(o, max);
        }
        if endless && self.flow.is_none() && !self.halted() {
            self.end_command_budget();
        }
        out
    }

    /// Paths matching a wildcard item, as written plus the matched name.
    fn wild_items(&self, item: &str, dirs: bool) -> Vec<String> {
        let item = item.trim_matches('"');
        let Ok(wp) = self.parse_win(item) else {
            return Vec::new();
        };
        let pattern = wp.name().unwrap_or_default().to_owned();
        let prefix = match item.rfind(['\\', '/', ':']) {
            Some(i) => item.get(..=i).unwrap_or_default().to_owned(),
            None => String::new(),
        };
        match self.matches_in(&wp.parent(), &pattern) {
            Ok(v) => v
                .into_iter()
                .filter(|(_, m)| (m.kind == FileKind::Dir) == dirs && self.visible(m))
                .map(|(n, _)| format!("{prefix}{n}"))
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// `for /r`: for every directory below `root` (preorder), the items of the set.
    fn recursive_items(
        &self,
        root: Option<&str>,
        set: &str,
        var: char,
    ) -> Vec<Vec<(char, String)>> {
        let start = match root {
            Some(r) => self
                .parse_win(r)
                .and_then(|w| self.locate(&w))
                .map(|(_, s)| s),
            None => Ok(self.cwd_path()),
        };
        let Ok(start) = start else {
            return Vec::new();
        };
        let mut dirs = vec![start];
        let mut i = 0usize;
        let cap = self.ctx.limits.max_tree_entries;
        while let Some(d) = dirs.get(i).cloned() {
            i += 1;
            if dirs.len() >= cap {
                break;
            }
            if let Ok(v) = self.matches_in(&d, "*") {
                let mut sub: Vec<WinPath> = v
                    .into_iter()
                    .filter(|(_, m)| m.kind == FileKind::Dir && self.visible(m))
                    .map(|(n, _)| d.join(&n))
                    .collect();
                let room = cap.saturating_sub(dirs.len());
                sub.truncate(room);
                // Preorder: children right after their parent.
                let tail = dirs.split_off(i);
                dirs.extend(sub);
                dirs.extend(tail);
            }
        }
        let items = split_set(set);
        let mut out = Vec::new();
        for d in dirs {
            for item in &items {
                if has_wildcard(item) {
                    if let Ok(v) = self.matches_in(&d, item.trim_matches('"')) {
                        for (n, m) in v {
                            if m.kind != FileKind::Dir && self.visible(&m) {
                                out.push(vec![(var, d.join(&n).show())]);
                            }
                        }
                    }
                } else {
                    out.push(vec![(
                        var,
                        format!("{}\\{}", d.show().trim_end_matches('\\'), item),
                    )]);
                }
                if out.len() >= cap {
                    return out;
                }
            }
        }
        out
    }

    /// `for /f`: the lines of files, a string, or a command's output, split into tokens.
    async fn line_items(
        &mut self,
        opts: &str,
        set: &str,
        var: char,
        io: &mut dyn Interaction,
    ) -> (Vec<Vec<(char, String)>>, Out) {
        let o = ForOptions::parse(opts);
        let s = set.trim();
        let mut err = Out::default();
        let (cmd_q, str_q) = if o.usebackq { ('`', '\'') } else { ('\'', '"') };
        let text: Vec<u8> = if s.len() >= 2 && s.starts_with(cmd_q) && s.ends_with(cmd_q) {
            let inner = s.get(1..s.len() - 1).unwrap_or_default().to_owned();
            let mut child = self.run_child(&inner, None, io).await;
            let data = child.take_stdout();
            if child.cut {
                self.note_cut();
            }
            err = child;
            data
        } else if s.len() >= 2 && s.starts_with(str_q) && s.ends_with(str_q) {
            s.get(1..s.len() - 1)
                .unwrap_or_default()
                .as_bytes()
                .to_vec()
        } else {
            let mut all = Vec::new();
            for f in parse::split_args(s, false) {
                if self.halted() {
                    break;
                }
                match self.resolve(&f).and_then(|(vp, _)| self.read_file(&vp)) {
                    Ok(d) => {
                        all.extend(d);
                        if all.last() != Some(&b'\n') {
                            all.push(b'\n');
                        }
                    }
                    Err(_) => {
                        let mut r = Res::default();
                        self.fail_path(&mut r, "for", "cannot_find_file", &f, 1);
                        self.status = r.status;
                        err.push(
                            Stream::Stderr,
                            r.stderr,
                            0,
                            self.ctx.limits.max_output_bytes,
                        );
                        return (Vec::new(), err);
                    }
                }
                if all.len() > self.ctx.limits.max_file_bytes {
                    break;
                }
            }
            all
        };
        if !self.charge_bytes(text.len()) {
            return (Vec::new(), err);
        }
        let text = String::from_utf8_lossy(&text).into_owned();
        let mut items = Vec::new();
        let cap = self.ctx.limits.max_tree_entries;
        for line in text.lines().skip(o.skip) {
            let line = line.trim_end_matches('\r');
            if line.is_empty() || o.eol.is_some_and(|c| line.starts_with(c)) {
                continue;
            }
            if !self.charge(line.len() as u64 + 8) || !self.charge_bytes(line.len()) {
                break;
            }
            let values = o.tokens_of(line);
            if values.is_empty() {
                continue;
            }
            let mut b = Vec::new();
            let mut v = var;
            for val in values {
                b.push((v, val));
                v = char::from_u32(u32::from(v).saturating_add(1)).unwrap_or(v);
            }
            items.push(b);
            if items.len() >= cap {
                break;
            }
        }
        (items, err)
    }
}

/// `if a OP b`: `==` is exact; the others compare numerically when both sides are numbers.
fn compare(a: &str, op: CmpOp, b: &str, icase: bool) -> bool {
    if op == CmpOp::Same {
        return if icase {
            a.to_lowercase() == b.to_lowercase()
        } else {
            a == b
        };
    }
    let ord = match (parse_int(a), parse_int(b)) {
        (Some(x), Some(y)) => x.cmp(&y),
        _ if icase => a.to_lowercase().cmp(&b.to_lowercase()),
        _ => a.cmp(b),
    };
    use std::cmp::Ordering::*;
    match op {
        CmpOp::Equ | CmpOp::Same => ord == Equal,
        CmpOp::Neq => ord != Equal,
        CmpOp::Lss => ord == Less,
        CmpOp::Leq => ord != Greater,
        CmpOp::Gtr => ord == Greater,
        CmpOp::Geq => ord != Less,
    }
}

/// Items of a `for` set: separated by blanks, `,` `;` `=`, quotes kept.
fn split_set(set: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in set.chars() {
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

/// The variables of one iteration, put into the words of a parsed `for` body. What they
/// hold is not read again as syntax. The tree is as deep as the parser let it be.
struct Fill<'a> {
    bindings: &'a [(char, String)],
    modify: &'a dyn Fn(&str, &str) -> String,
    /// How many bytes the words of one iteration may still take.
    left: usize,
    /// How many they took.
    made: usize,
}

impl Fill<'_> {
    fn text(&mut self, s: &str) -> String {
        let out = substitute(s, self.bindings, self.modify, self.left);
        self.left = self.left.saturating_sub(out.len());
        self.made = self.made.saturating_add(out.len());
        out
    }

    fn redirs(&mut self, redirs: &[parse::Redir]) -> Vec<parse::Redir> {
        redirs
            .iter()
            .map(|r| {
                let mut r = r.clone();
                if let Target::Path(p) = &r.target {
                    r.target = Target::Path(self.text(p));
                }
                r
            })
            .collect()
    }

    fn node(&mut self, node: &Node) -> Node {
        Node(
            node.0
                .iter()
                .map(|chain| {
                    chain
                        .iter()
                        .map(|(join, pipe)| (*join, pipe.iter().map(|c| self.cmd(c)).collect()))
                        .collect()
                })
                .collect(),
        )
    }

    fn cmd(&mut self, cmd: &Cmd) -> Cmd {
        match cmd {
            Cmd::Simple { text, redirs } => Cmd::Simple {
                text: self.text(text),
                redirs: self.redirs(redirs),
            },
            Cmd::Group(node, redirs) => Cmd::Group(Box::new(self.node(node)), self.redirs(redirs)),
            Cmd::If(i) => Cmd::If(Box::new(IfCmd {
                icase: i.icase,
                not: i.not,
                cond: match &i.cond {
                    Cond::Exist(a) => Cond::Exist(self.text(a)),
                    Cond::Defined(a) => Cond::Defined(self.text(a)),
                    Cond::ErrorLevel(a) => Cond::ErrorLevel(self.text(a)),
                    Cond::Cmp(a, op, b) => Cond::Cmp(self.text(a), *op, self.text(b)),
                },
                then: self.node(&i.then),
                els: i.els.as_ref().map(|e| self.node(e)),
            })),
            Cmd::For(f) => Cmd::For(Box::new(ForCmd {
                kind: match &f.kind {
                    ForKind::Recursive(Some(root)) => ForKind::Recursive(Some(self.text(root))),
                    ForKind::Lines(options) => ForKind::Lines(self.text(options)),
                    k => k.clone(),
                },
                var: f.var,
                set: self.text(&f.set),
                body: self.text(&f.body),
                node: self.node(&f.node),
            })),
            Cmd::Empty => Cmd::Empty,
        }
    }
}

/// Replaces `%v`, `%%v` and `%~modifiersv` in one word of a `for` body.
fn substitute(
    body: &str,
    bindings: &[(char, String)],
    modify: &dyn Fn(&str, &str) -> String,
    max: usize,
) -> String {
    let chars: Vec<char> = body.chars().collect();
    let mut out = String::with_capacity(body.len());
    let mut i = 0usize;
    let value = |k: usize| {
        let c = chars.get(k)?;
        bindings
            .iter()
            .find(|(v, _)| v == c)
            .map(|(_, s)| s.as_str())
    };
    while let Some(&c) = chars.get(i) {
        // A value may be long and the body may name it often.
        if out.len() > max {
            break;
        }
        if c != '%' {
            out.push(c);
            i += 1;
            continue;
        }
        let mut j = i + 1;
        if chars.get(j) == Some(&'%') {
            j += 1;
        }
        if chars.get(j) == Some(&'~') {
            j += 1;
            // The modifiers are as many letters as still leave a variable after them.
            let mut end = j;
            while chars
                .get(end)
                .is_some_and(|m| parse::MODIFIERS.contains(m.to_ascii_lowercase()))
            {
                end += 1;
            }
            if let Some((k, v)) = (j..=end).rev().find_map(|k| value(k).map(|v| (k, v))) {
                let letters: String = chars.get(j..k).unwrap_or_default().iter().collect();
                out.push_str(&modify(v, &letters.to_ascii_lowercase()));
                i = k + 1;
                continue;
            }
        } else if let Some(v) = value(j) {
            out.push_str(v);
            i = j + 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Options of `for /f`.
struct ForOptions {
    /// Token numbers (1-based), in order; `rest` adds the remainder after the last one.
    tokens: Vec<usize>,
    rest: bool,
    delims: Vec<char>,
    skip: usize,
    eol: Option<char>,
    usebackq: bool,
}

impl ForOptions {
    fn parse(s: &str) -> Self {
        let mut o = ForOptions {
            tokens: vec![1],
            rest: false,
            delims: vec![' ', '\t'],
            skip: 0,
            eol: Some(';'),
            usebackq: false,
        };
        let lower = s.to_ascii_lowercase();
        if let Some(p) = lower.find("delims=") {
            let after = s.get(p + 7..).unwrap_or_default();
            let la = lower.get(p + 7..).unwrap_or_default();
            let end = ["tokens=", "skip=", "eol=", "usebackq"]
                .iter()
                .filter_map(|k| la.find(&format!(" {k}")))
                .min()
                .unwrap_or(after.len());
            o.delims = after.get(..end).unwrap_or_default().chars().collect();
        }
        for part in lower.split_whitespace() {
            if let Some(t) = part.strip_prefix("tokens=") {
                o.tokens.clear();
                for piece in t.split(',') {
                    let (piece, star) = match piece.strip_suffix('*') {
                        Some(p) => (p, true),
                        None => (piece, false),
                    };
                    if let Some((a, b)) = piece.split_once('-') {
                        if let (Ok(a), Ok(b)) = (a.parse::<usize>(), b.parse::<usize>()) {
                            for n in a..=b.min(a.saturating_add(31)) {
                                o.tokens.push(n);
                            }
                        }
                    } else if let Ok(n) = piece.parse::<usize>() {
                        o.tokens.push(n);
                    }
                    if star {
                        o.rest = true;
                    }
                }
            } else if let Some(n) = part.strip_prefix("skip=") {
                o.skip = n.parse().unwrap_or(0);
            } else if let Some(e) = part.strip_prefix("eol=") {
                o.eol = s
                    .get(lower.find("eol=").map_or(0, |p| p + 4)..)
                    .and_then(|r| r.chars().next())
                    .or(e.chars().next());
            } else if part == "usebackq" {
                o.usebackq = true;
            }
        }
        o.tokens.sort_unstable();
        o.tokens.dedup();
        o
    }

    /// Values for the variables of one line.
    fn tokens_of(&self, line: &str) -> Vec<String> {
        let is_delim = |c: char| self.delims.contains(&c);
        let trimmed = line.trim_start_matches(is_delim);
        if self.tokens.is_empty() && self.rest {
            return vec![trimmed.to_owned()];
        }
        // Token spans.
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let mut start: Option<usize> = None;
        for (i, c) in line.char_indices() {
            if is_delim(c) {
                if let Some(s) = start.take() {
                    spans.push((s, i));
                }
            } else if start.is_none() {
                start = Some(i);
            }
        }
        if let Some(s) = start {
            spans.push((s, line.len()));
        }
        let mut out = Vec::new();
        let mut last_end = None;
        for &n in &self.tokens {
            if let Some(&(a, b)) = n.checked_sub(1).and_then(|k| spans.get(k)) {
                out.push(line.get(a..b).unwrap_or_default().to_owned());
                last_end = Some((n, b));
            }
        }
        if self.rest {
            let after = match last_end {
                Some((n, _)) => spans.get(n).map(|&(a, _)| a),
                None => spans.first().map(|&(a, _)| a),
            };
            if let Some(a) = after {
                out.push(line.get(a..).unwrap_or_default().to_owned());
            }
        }
        out
    }
}

/// Simple commands of a line for the `CommandLine` event.
fn summarize(node: &Node, out: &mut Vec<ParsedCommand>) {
    for (ci, chain) in node.0.iter().enumerate() {
        for (pi, (_, pipe)) in chain.iter().enumerate() {
            for (k, cmd) in pipe.iter().enumerate() {
                let then = if k + 1 < pipe.len() {
                    "|"
                } else if let Some((j, _)) = chain.get(pi + 1) {
                    if *j == Join::And { "&&" } else { "||" }
                } else if ci + 1 < node.0.len() {
                    "&"
                } else {
                    ""
                };
                match cmd {
                    Cmd::Simple { text, redirs } => out.push(ParsedCommand {
                        words: parse::split_args(text, false),
                        redirections: redirs.iter().map(parse::Redir::display).collect(),
                        then: then.to_owned(),
                    }),
                    Cmd::Group(n, _) => summarize(n, out),
                    Cmd::If(i) => {
                        summarize(&i.then, out);
                        if let Some(e) = &i.els {
                            summarize(e, out);
                        }
                    }
                    Cmd::For(f) => out.push(ParsedCommand {
                        words: vec![
                            "for".into(),
                            format!("({})", f.set),
                            "do".into(),
                            f.body.clone(),
                        ],
                        redirections: Vec::new(),
                        then: then.to_owned(),
                    }),
                    Cmd::Empty => {}
                }
                if out.len() >= 256 {
                    return;
                }
            }
        }
    }
}
