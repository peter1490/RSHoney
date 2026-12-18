//! The shell interpreter: expansion, pipelines, redirections and command dispatch.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use indexmap::IndexMap;
use minijinja::value::Value;
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

use super::dialect::{CommandSpec, CompiledShell, ScriptMode};
use super::fs::{Creator, FileKind, FileMeta, FsError, PathError, ShellFs, VPath};
use super::syntax::{
    self, AndOr, Compound, ParseError, ParseLimits, ParseOptions, Pipeline, Redir, RedirOp, Script,
    SimpleCmd, Word,
};
use crate::engine::{FlushResult, Interaction, Response, SessionCtx, Stream};
use crate::error::DialectError;
use crate::event::{
    EngineKind, MissReason, ParsedCommand, ParsedLine, ResponseSource, ShellEvent, WriteCause,
};
use crate::hooks::{ExecKind, ExecOutcome, ExecRequest};
use crate::raw::RawText;
use crate::template::to_value;
use crate::term::{CompletionResult, LineAssist, TermSize};

/// What a shell decoy's persona contributes.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellPersona {
    /// Facts for templates: `hostname`, `tz_offset`, `tz_name`, `elf_machine`, process and
    /// network tables, uptime origin…
    #[serde(default)]
    pub facts: Json,
    /// User the session runs as; must exist in the virtual `/etc/passwd`.
    pub login: String,
    /// Starting directory (default: the user's home).
    #[serde(default)]
    pub cwd: Option<String>,
    /// File-creation mask.
    #[serde(default = "umask")]
    pub umask: u32,
    /// Value of `$$` (default: drawn from the environment's randomness).
    #[serde(default)]
    pub pid: Option<u32>,
}

fn umask() -> u32 {
    0o022
}

/// A `/etc/passwd` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PwEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub home: String,
    pub shell: String,
}

/// A `/etc/group` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrEntry {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

fn parse_passwd(data: &[u8]) -> Vec<PwEntry> {
    String::from_utf8_lossy(data)
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some(PwEntry {
                name: (*f.first()?).to_owned(),
                uid: f.get(2)?.parse().ok()?,
                gid: f.get(3)?.parse().ok()?,
                gecos: f.get(4).copied().unwrap_or_default().to_owned(),
                home: f.get(5).copied().unwrap_or("/").to_owned(),
                shell: f.get(6).copied().unwrap_or_default().to_owned(),
            })
        })
        .take(10_000)
        .collect()
}

fn parse_group(data: &[u8]) -> Vec<GrEntry> {
    String::from_utf8_lossy(data)
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some(GrEntry {
                name: (*f.first()?).to_owned(),
                gid: f.get(2)?.parse().ok()?,
                members: f
                    .get(3)
                    .map(|m| {
                        m.split(',')
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
            })
        })
        .take(10_000)
        .collect()
}

/// Result of one simple command.
#[derive(Clone, Debug, Default)]
pub(super) struct Outcome {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: i32,
    pub delay_ms: u64,
    /// The answer is incomplete: report a miss (the hook may replace the answer).
    pub missing: Option<MissReason>,
    /// Source of the answer when not exact.
    pub source: Option<ResponseSource>,
}

impl Outcome {
    pub fn ok(stdout: Vec<u8>) -> Self {
        Self {
            stdout,
            ..Default::default()
        }
    }

    pub fn status(status: i32) -> Self {
        Self {
            status,
            ..Default::default()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Dest {
    Stdout,
    Stderr,
    Null,
    File(usize),
}

/// Where a command's standard streams go after its redirections.
#[derive(Clone, Debug)]
pub(super) struct Routing {
    pub d1: Dest,
    pub d2: Dest,
    pub files: Vec<(String, bool)>,
    pub stdin: Option<Vec<u8>>,
}

/// Pending control transfer (`break`, `continue`, `return`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Flow {
    #[default]
    None,
    Break(usize),
    Continue(usize),
    Return,
}

/// A background job.
#[derive(Clone, Debug)]
pub(super) struct Job {
    pub n: usize,
    pub pid: u32,
    pub text: String,
    /// Monotonic milliseconds at which the job is over.
    pub done_at: u64,
    pub status: i32,
}

/// `set` options.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ShellOpts {
    pub errexit: bool,
    pub nounset: bool,
    pub xtrace: bool,
    pub noglob: bool,
    pub pipefail: bool,
}

/// The Unix-like shell emulator for one session.
pub struct ShellEngine {
    pub(super) d: Arc<CompiledShell>,
    pub(super) ctx: Arc<SessionCtx>,
    pub(super) fs: Box<dyn ShellFs>,
    pub(super) facts: Json,
    facts_v: Value,
    data_v: Value,
    pub(super) passwd: Vec<PwEntry>,
    pub(super) groups: Vec<GrEntry>,
    pub(super) user: PwEntry,
    pub(super) cwd: VPath,
    pub(super) vars: IndexMap<String, String>,
    pub(super) status: i32,
    pub(super) history: VecDeque<String>,
    pub(super) pid: u32,
    pub(super) umask: u32,
    pub(super) positional: Vec<String>,
    pub(super) tty: bool,
    pub(super) size: TermSize,
    pub(super) budget: usize,
    pub(super) depth: usize,
    pub(super) capture: usize,
    pub(super) line: Vec<u8>,
    pub(super) logout: bool,
    pub(super) funcs: IndexMap<String, Arc<SimpleCmd>>,
    /// Saved values of `local` variables, one frame per function call.
    pub(super) locals: Vec<Vec<(String, Option<String>)>>,
    pub(super) flow: Flow,
    pub(super) loop_depth: usize,
    pub(super) func_depth: usize,
    pub(super) call_depth: usize,
    /// Standard input inherited by the commands of a compound (data, read position).
    pub(super) stdin_stack: Vec<(Vec<u8>, usize)>,
    pub(super) jobs: Vec<Job>,
    pub(super) last_bg_pid: Option<u32>,
    pub(super) last_pid: u32,
    pub(super) bg_depth: usize,
    pub(super) bg_delay: u64,
    pub(super) line_delay: u64,
    pub(super) interrupted: bool,
    pub(super) interactive: bool,
    pub(super) pending: Vec<u8>,
    pub(super) opts: ShellOpts,
    pub(super) cond_depth: usize,
    pub(super) expand_failed: bool,
    pub(super) budget_reported: bool,
}

impl std::fmt::Debug for ShellEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShellEngine")
            .field("dialect", &self.d.dialect.name)
            .field("cwd", &self.cwd.to_string())
            .finish()
    }
}

impl ShellEngine {
    /// An engine for one session over `fs`.
    pub fn new(
        d: Arc<CompiledShell>,
        persona: ShellPersona,
        fs: Box<dyn ShellFs>,
        ctx: Arc<SessionCtx>,
        tty: bool,
        size: TermSize,
    ) -> Result<Self, DialectError> {
        let max = ctx.limits.max_file_bytes;
        let passwd = VPath::parse("/etc/passwd")
            .ok()
            .and_then(|p| fs.read(&p, max).ok())
            .map(|b| parse_passwd(&b))
            .unwrap_or_default();
        let groups = VPath::parse("/etc/group")
            .ok()
            .and_then(|p| fs.read(&p, max).ok())
            .map(|b| parse_group(&b))
            .unwrap_or_default();
        let user = passwd
            .iter()
            .find(|u| u.name == persona.login)
            .cloned()
            .ok_or_else(|| {
                DialectError::new(
                    "persona.login",
                    format!("user {:?} is not in the virtual /etc/passwd", persona.login),
                )
            })?;
        let home = VPath::parse(&user.home).unwrap_or_default();
        let cwd = persona
            .cwd
            .as_deref()
            .and_then(|c| VPath::parse(c).ok())
            .unwrap_or(home);
        let pid = persona.pid.unwrap_or_else(|| {
            let r = u32::from_le_bytes(rsh_base::random_array::<4>(ctx.env.as_ref()));
            1000 + r % 30_000
        });
        let facts_v = to_value(&persona.facts);
        let data_v = to_value(&d.dialect.data);
        let mut e = Self {
            d,
            ctx,
            fs,
            facts: persona.facts,
            facts_v,
            data_v,
            passwd,
            groups,
            user,
            cwd,
            vars: IndexMap::new(),
            status: 0,
            history: VecDeque::new(),
            pid,
            umask: persona.umask & 0o777,
            positional: Vec::new(),
            tty,
            size,
            budget: 0,
            depth: 0,
            capture: 0,
            line: Vec::new(),
            logout: false,
            funcs: IndexMap::new(),
            locals: Vec::new(),
            flow: Flow::None,
            loop_depth: 0,
            func_depth: 0,
            call_depth: 0,
            stdin_stack: Vec::new(),
            jobs: Vec::new(),
            last_bg_pid: None,
            last_pid: pid,
            bg_depth: 0,
            bg_delay: 0,
            line_delay: 0,
            interrupted: false,
            interactive: false,
            pending: Vec::new(),
            opts: ShellOpts::default(),
            cond_depth: 0,
            expand_failed: false,
            budget_reported: false,
        };
        let env = e.d.dialect.env.clone();
        for (k, t) in env {
            let ctx = e.context(BTreeMap::new());
            let v =
                e.d.templates
                    .render_inline(&t, &ctx)
                    .map_err(|err| DialectError::new(format!("env.{k}"), err.to_string()))?;
            e.set_var(k, v);
        }
        Ok(e)
    }

    /// The virtual filesystem (to persist the actor's state after the session).
    pub fn fs(&self) -> &dyn ShellFs {
        self.fs.as_ref()
    }

    /// Takes the filesystem back.
    pub fn into_fs(self) -> Box<dyn ShellFs> {
        self.fs
    }

    /// Working directory.
    pub fn cwd(&self) -> String {
        self.cwd.to_string()
    }

    /// Exit status of the last command.
    pub fn last_status(&self) -> i32 {
        self.status
    }

    /// Dialect name.
    pub fn dialect_name(&self) -> &str {
        &self.d.dialect.name
    }

    /// Terminal size changed.
    pub fn set_size(&mut self, size: TermSize) {
        self.size = size;
    }

    /// Whether the session has a terminal.
    pub fn set_tty(&mut self, tty: bool) {
        self.tty = tty;
    }

    /// Sets a shell variable within the session's variable limits.
    pub(super) fn set_var(&mut self, name: String, value: String) {
        let max = self.ctx.limits.max_variable_bytes;
        let mut value = value;
        if value.len() > max {
            let mut cut = max;
            while !value.is_char_boundary(cut) {
                cut -= 1;
            }
            value.truncate(cut);
        }
        if !self.vars.contains_key(&name) && self.vars.len() >= self.ctx.limits.max_variables {
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "variable_limit".into(),
                detail: name,
            });
            return;
        }
        self.vars.insert(name, value);
    }

    pub(super) fn hostname(&self) -> String {
        self.facts
            .get("hostname")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_owned()
    }

    pub(super) fn cwd_tilde(&self) -> String {
        let cwd = self.cwd.to_string();
        let home = &self.user.home;
        if home.len() > 1 && (cwd == *home || cwd.starts_with(&format!("{home}/"))) {
            format!("~{}", cwd.get(home.len()..).unwrap_or_default())
        } else {
            cwd
        }
    }

    pub(super) fn context(&self, extra: BTreeMap<&'static str, Value>) -> Value {
        let mut m = self.ctx.base_context();
        m.insert("facts", self.facts_v.clone());
        m.insert("data", self.data_v.clone());
        m.insert("env", to_value(&self.vars));
        m.insert("user", Value::from(self.user.name.clone()));
        m.insert("uid", Value::from(self.user.uid));
        m.insert("gid", Value::from(self.user.gid));
        m.insert("home", Value::from(self.user.home.clone()));
        m.insert("hostname", Value::from(self.hostname()));
        m.insert("cwd", Value::from(self.cwd.to_string()));
        m.insert("cwd_tilde", Value::from(self.cwd_tilde()));
        m.insert("status", Value::from(self.status));
        m.insert("pid", Value::from(self.pid));
        m.insert("tty", Value::from(self.tty));
        m.insert("cols", Value::from(self.size.cols));
        m.insert("rows", Value::from(self.size.rows));
        m.insert("users", to_value(&self.passwd));
        m.insert("groups", to_value(&self.groups));
        m.insert(
            "user_groups",
            to_value(&self.groups_of(&self.user.name, self.user.gid)),
        );
        m.extend(extra);
        Value::from(m)
    }

    pub(super) fn groups_of(&self, name: &str, primary: u32) -> Vec<GrEntry> {
        let mut v: Vec<GrEntry> = self
            .groups
            .iter()
            .filter(|g| g.gid == primary)
            .cloned()
            .collect();
        for g in &self.groups {
            if g.gid != primary && g.members.iter().any(|m| m == name) {
                v.push(g.clone());
            }
        }
        v
    }

    /// Whether the session reads further lines of an unfinished command: set for login
    /// sessions, not for exec requests.
    pub fn set_interactive(&mut self, on: bool) {
        self.interactive = on;
        if !on {
            self.pending.clear();
        }
    }

    /// Whether an unfinished command waits for continuation lines.
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Drops an unfinished command (the interrupt key at a continuation prompt).
    pub fn cancel_pending(&mut self) -> bool {
        let had = !self.pending.is_empty();
        self.pending.clear();
        had
    }

    /// Renders the prompt (the continuation prompt while a command is unfinished).
    pub fn prompt(&mut self) -> String {
        let ctx = self.context(BTreeMap::new());
        let src = match (&self.d.dialect.continuation_prompt, self.pending.is_empty()) {
            (Some(p), false) => p.clone(),
            _ => self.d.dialect.prompt.clone(),
        };
        match self.d.templates.render_inline(&src, &ctx) {
            Ok(p) => p,
            Err(e) => {
                self.ctx.render_anomaly(&e.to_string());
                String::new()
            }
        }
    }

    /// Text printed after login.
    pub fn banner(&mut self) -> Option<String> {
        let src = self.d.dialect.banner.clone()?;
        let ctx = self.context(BTreeMap::new());
        let r = self.d.templates.render_inline(&src, &ctx);
        self.ctx.flush_honeytokens();
        r.map_err(|e| self.ctx.render_anomaly(&e.to_string())).ok()
    }

    /// Text printed on logout.
    pub fn logout_text(&mut self) -> Option<String> {
        let src = self.d.dialect.logout_text.clone()?;
        let ctx = self.context(BTreeMap::new());
        self.d.templates.render_inline(&src, &ctx).ok()
    }

    // -----------------------------------------------------------------------------------
    // Texts
    // -----------------------------------------------------------------------------------

    /// Renders text `<cmd>.<key>` / `<key>`. `None` if absent or failing.
    pub(super) fn text(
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
        let ctx = self.context(extra);
        match self.d.templates.render_inline(src, &ctx) {
            Ok(s) => Some(s),
            Err(e) => {
                self.ctx.render_anomaly(&e.to_string());
                None
            }
        }
    }

    /// Appends an error text to `o.stderr` and sets the status; records a missing text.
    pub(super) fn fail(
        &self,
        o: &mut Outcome,
        cmd: &str,
        key: &str,
        extra: BTreeMap<&'static str, Value>,
        default_status: i32,
    ) {
        match self.text(cmd, key, extra) {
            Some(t) => o.stderr.extend_from_slice(t.as_bytes()),
            None => {
                if o.missing.is_none() {
                    o.missing = Some(MissReason::MissingText {
                        key: format!("{cmd}.{key}"),
                    });
                }
            }
        }
        o.status = self.d.status(cmd, key).unwrap_or(default_status);
    }

    /// Shortcut: error about a path.
    pub(super) fn fail_path(
        &self,
        o: &mut Outcome,
        cmd: &str,
        key: &str,
        path: &str,
        default_status: i32,
    ) {
        let mut x = BTreeMap::new();
        x.insert("path", Value::from(path.to_owned()));
        self.fail(o, cmd, key, x, default_status);
    }

    /// An integer setting.
    pub(super) fn opt_u64(&self, cmd: &str, key: &str) -> Option<u64> {
        self.d.option(cmd, key).and_then(Json::as_u64)
    }

    // -----------------------------------------------------------------------------------
    // Paths, permissions and file I/O
    // -----------------------------------------------------------------------------------

    pub(super) fn path(&self, s: &str) -> Result<VPath, FsError> {
        let l = &self.ctx.limits;
        VPath::resolve(&self.cwd, s, l.max_path_depth, l.max_name_bytes).map_err(|e| match e {
            PathError::Empty => FsError::NotFound,
            PathError::TooDeep | PathError::NameTooLong => FsError::Invalid,
        })
    }

    /// Whether the session user may access `m` for `want` (4 read, 2 write, 1 execute).
    pub(super) fn can(&self, m: &FileMeta, want: u32) -> bool {
        if self.user.uid == 0 {
            return want != 1 || m.kind == FileKind::Dir || m.mode & 0o111 != 0;
        }
        let shift = if m.uid == self.user.uid {
            6
        } else if m.gid == self.user.gid
            || self
                .groups_of(&self.user.name, self.user.gid)
                .iter()
                .any(|g| g.gid == m.gid)
        {
            3
        } else {
            0
        };
        (m.mode >> shift) & want == want
    }

    pub(super) fn creator(&self, base: u32) -> Creator {
        Creator {
            uid: self.user.uid,
            gid: self.user.gid,
            mode: base & !self.umask,
            now: self.ctx.now_secs(),
        }
    }

    /// Reads a file as the session user, reporting the read.
    pub(super) fn read_file(&mut self, s: &str) -> Result<Vec<u8>, FsError> {
        let p = self.path(s)?;
        let m = self.fs.stat(&p)?;
        if m.kind == FileKind::Dir {
            return Err(FsError::IsADirectory);
        }
        if !self.can(&m, 4) {
            return Err(FsError::PermissionDenied);
        }
        let data = self.fs.read(&p, self.ctx.limits.max_file_bytes)?;
        self.ctx.emit(ShellEvent::FileRead {
            path: p.to_string(),
            bytes: data.len() as u64,
        });
        Ok(data)
    }

    /// Writes a file as the session user, reporting the write with the resulting hash.
    pub(super) fn write_file(
        &mut self,
        s: &str,
        data: &[u8],
        append: bool,
        cause: WriteCause,
    ) -> Result<VPath, FsError> {
        let p = self.path(s)?;
        if data.len() > self.ctx.limits.max_file_bytes {
            return Err(FsError::TooLarge);
        }
        match self.fs.stat(&p) {
            Ok(m) => {
                if m.kind == FileKind::Dir {
                    return Err(FsError::IsADirectory);
                }
                if !self.can(&m, 2) {
                    return Err(FsError::PermissionDenied);
                }
            }
            Err(FsError::NotFound) => {
                let parent = self.fs.stat(&p.parent())?;
                if parent.kind != FileKind::Dir {
                    return Err(FsError::NotADirectory);
                }
                if !self.can(&parent, 2) {
                    return Err(FsError::PermissionDenied);
                }
            }
            Err(e) => return Err(e),
        }
        let who = self.creator(0o666);
        self.fs.write(&p, data, append, who)?;
        let full = self
            .fs
            .read(&p, self.ctx.limits.max_file_bytes)
            .unwrap_or_default();
        self.ctx.emit(ShellEvent::FileWritten {
            path: p.to_string(),
            bytes: full.len() as u64,
            sha256: hex::encode(Sha256::digest(&full)),
            cause,
        });
        Ok(p)
    }

    // -----------------------------------------------------------------------------------
    // Entry points
    // -----------------------------------------------------------------------------------

    pub(super) fn parse_limits(&self) -> ParseLimits {
        ParseLimits {
            max_tokens: self.ctx.limits.max_tokens,
            max_commands: self.ctx.limits.max_commands_per_line,
        }
    }

    pub(super) fn parse_options(&self) -> ParseOptions {
        ParseOptions {
            grammar: self.d.dialect.grammar,
            max_depth: self.ctx.limits.max_syntax_depth,
        }
    }

    fn summary(script: &Script) -> Vec<ParsedCommand> {
        let mut out = Vec::new();
        Self::summary_into(script, &mut out, 0);
        out
    }

    fn summary_into(script: &Script, out: &mut Vec<ParsedCommand>, depth: usize) {
        if depth > 64 || out.len() > 4096 {
            return;
        }
        for (ao, bg) in &script.items {
            let pipes = std::iter::once(&ao.first).chain(ao.rest.iter().map(|(_, p)| p));
            let connectors = ao
                .rest
                .iter()
                .map(|(l, _)| match l {
                    syntax::Logic::And => "&&",
                    syntax::Logic::Or => "||",
                })
                .chain(std::iter::once(if *bg { "&" } else { ";" }));
            for (p, after) in pipes.zip(connectors) {
                let k = p.cmds.len();
                for (ci, c) in p.cmds.iter().enumerate() {
                    let then = if ci + 1 < k { "|" } else { after };
                    let mut words: Vec<String> = c
                        .assigns
                        .iter()
                        .map(|(n, w)| format!("{n}={}", w.display()))
                        .collect();
                    words.extend(c.words.iter().map(Word::display));
                    if let Some(comp) = &c.compound {
                        words.insert(0, Self::compound_keyword(comp).to_owned());
                    }
                    out.push(ParsedCommand {
                        words,
                        redirections: c.redirs.iter().map(syntax::Redir::display).collect(),
                        then: then.to_owned(),
                    });
                    if let Some(comp) = &c.compound {
                        Self::summary_compound(comp, out, depth + 1);
                    }
                }
            }
        }
    }

    fn compound_keyword(c: &Compound) -> &'static str {
        match c {
            Compound::Group(_) => "{",
            Compound::Subshell(_) => "(",
            Compound::If { .. } => "if",
            Compound::Loop { until: false, .. } => "while",
            Compound::Loop { until: true, .. } => "until",
            Compound::For { .. } | Compound::ArithFor { .. } => "for",
            Compound::Case { .. } => "case",
            Compound::Function { .. } => "function",
            Compound::Arith(_) => "((",
        }
    }

    fn summary_compound(c: &Compound, out: &mut Vec<ParsedCommand>, depth: usize) {
        match c {
            Compound::Group(s) | Compound::Subshell(s) => Self::summary_into(s, out, depth),
            Compound::If {
                branches,
                otherwise,
            } => {
                for (cond, body) in branches {
                    Self::summary_into(cond, out, depth);
                    Self::summary_into(body, out, depth);
                }
                if let Some(o) = otherwise {
                    Self::summary_into(o, out, depth);
                }
            }
            Compound::Loop { cond, body, .. } => {
                Self::summary_into(cond, out, depth);
                Self::summary_into(body, out, depth);
            }
            Compound::For { body, .. } | Compound::ArithFor { body, .. } => {
                Self::summary_into(body, out, depth);
            }
            Compound::Case { arms, .. } => {
                for a in arms {
                    Self::summary_into(&a.body, out, depth);
                }
            }
            Compound::Function { body, .. } => {
                if let Some(c) = &body.compound {
                    Self::summary_compound(c, out, depth + 1);
                }
            }
            Compound::Arith(_) => {}
        }
    }

    /// Answers one command line.
    pub async fn execute(&mut self, raw: &[u8], io: &mut dyn Interaction) -> Response {
        let mut resp = Response::default();
        let src: Vec<u8> = if self.pending.is_empty() {
            raw.to_vec()
        } else {
            let mut p = std::mem::take(&mut self.pending);
            p.push(b'\n');
            p.extend_from_slice(raw);
            p
        };
        let report = syntax::parse_report(&src, self.parse_limits(), &self.parse_options());
        if self.interactive
            && self.d.dialect.continuation_prompt.is_some()
            && report.incomplete.is_some()
            && src.len() <= self.ctx.limits.max_pending_input
        {
            self.pending = src;
            resp.exit_status = self.status;
            return resp;
        }
        let raw = src.as_slice();
        let seq = self.ctx.seq();
        self.line = raw.to_vec();
        let parsed = report.result;
        let summary = match &parsed {
            Ok(s) => ParsedLine::Shell {
                commands: Self::summary(s),
                error: None,
            },
            Err(e) => ParsedLine::Shell {
                commands: Vec::new(),
                error: Some(e.to_string()),
            },
        };
        self.ctx.emit(ShellEvent::CommandLine {
            seq,
            raw: RawText::from_bytes(raw),
            parsed: summary,
            context: self.cwd.to_string(),
        });
        let trimmed = String::from_utf8_lossy(raw).trim().to_owned();
        if !trimmed.is_empty() && self.ctx.limits.max_history > 0 {
            if self.history.len() >= self.ctx.limits.max_history {
                self.history.pop_front();
            }
            self.history
                .push_back(String::from_utf8_lossy(raw).into_owned());
        }
        self.budget = self.ctx.limits.max_script_commands;
        self.budget_reported = false;
        self.interrupted = false;
        self.flow = Flow::None;
        self.line_delay = 0;
        self.expand_failed = false;
        let shell = self.d.dialect.shell_name.clone();
        let max = self.ctx.limits.max_output_bytes;
        for d in &report.heredoc_eof {
            let mut x = BTreeMap::new();
            x.insert("delimiter", Value::from(d.clone()));
            if let Some(t) = self.text(&shell, "heredoc_eof", x) {
                resp.push(Stream::Stderr, t.as_bytes(), 0, max);
            }
        }
        match parsed {
            Ok(script) => {
                self.run_script(&script, &mut resp, io).await;
            }
            Err(e) => {
                let o = self.parse_error(&e).await;
                self.status = o.status;
                resp.push(Stream::Stdout, &o.stdout, 0, max);
                resp.push(Stream::Stderr, &o.stderr, 0, max);
                if let Some(s) = o.source {
                    resp.degrade_to(s);
                }
            }
        }
        if self.interrupted {
            self.status = self.interrupt_status();
        }
        self.flow = Flow::None;
        self.report_jobs(&mut resp).await;
        self.ctx.flush_honeytokens();
        if resp.truncated() {
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "output_truncated".to_owned(),
                detail: format!("{} bytes", self.ctx.limits.max_output_bytes),
            });
        }
        resp.exit_status = self.status;
        resp.logout = self.logout;
        resp
    }

    pub(super) fn interrupt_status(&self) -> i32 {
        let shell = &self.d.dialect.shell_name;
        self.d.status(shell, "interrupted").unwrap_or(130)
    }

    pub(super) async fn parse_error(&mut self, e: &ParseError) -> Outcome {
        let shell = self.d.dialect.shell_name.clone();
        let mut o = Outcome::default();
        let (key, reason) = match e {
            ParseError::Unexpected(tok) => {
                let mut x = BTreeMap::new();
                x.insert("token", Value::from(tok.clone()));
                self.fail(&mut o, &shell, "syntax_error", x, 2);
                ("syntax_error", None)
            }
            ParseError::Unterminated(what) => {
                let mut x = BTreeMap::new();
                x.insert("what", Value::from(*what));
                self.fail(&mut o, &shell, "unterminated", x, 2);
                ("unterminated", None)
            }
            ParseError::UnexpectedEof { expecting } => {
                let mut x = BTreeMap::new();
                x.insert("expecting", Value::from(expecting.clone()));
                self.fail(&mut o, &shell, "syntax_error_eof", x, 2);
                ("syntax_error_eof", None)
            }
            ParseError::Unsupported(c) => (
                "unsupported",
                Some(MissReason::UnsupportedSyntax {
                    construct: c.clone(),
                }),
            ),
            ParseError::TooComplex => (
                "too_complex",
                Some(MissReason::UnsupportedSyntax {
                    construct: "line too complex".into(),
                }),
            ),
        };
        if let Some(r) = reason {
            o.missing = Some(r);
            o.status = self.d.status(&shell, key).unwrap_or(0);
        }
        if let Some(reason) = o.missing.take() {
            let words = String::from_utf8_lossy(&self.line)
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            self.resolve_miss(&mut o, reason, words, None).await;
        }
        o
    }

    /// Runs one command line without a terminal and returns the response (exec requests).
    pub async fn exec(&mut self, raw: &[u8], io: &mut dyn Interaction) -> Response {
        let tty = self.tty;
        let interactive = self.interactive;
        self.tty = false;
        self.interactive = false;
        let r = self.execute(raw, io).await;
        self.tty = tty;
        self.interactive = interactive;
        r
    }

    // -----------------------------------------------------------------------------------
    // Execution
    // -----------------------------------------------------------------------------------

    /// Whether execution of the current line stops here.
    pub(super) fn stopped(&self) -> bool {
        self.logout || self.budget == 0 || self.interrupted || self.flow != Flow::None
    }

    /// Takes one unit of the line's command budget; false (and one anomaly) when spent.
    pub(super) fn spend(&mut self) -> bool {
        if self.budget == 0 {
            if !self.budget_reported {
                self.budget_reported = true;
                self.ctx.emit(ShellEvent::Anomaly {
                    kind: "command_budget".into(),
                    detail: format!("{} commands", self.ctx.limits.max_script_commands),
                });
            }
            return false;
        }
        self.budget -= 1;
        true
    }

    /// The part of `ms` this line may still spend waiting (background jobs keep theirs).
    pub(super) fn take_delay(&mut self, ms: u64) -> u64 {
        let ms = ms.min(self.ctx.limits.max_delay_ms);
        if self.bg_depth > 0 {
            self.bg_delay = self.bg_delay.saturating_add(ms);
            return 0;
        }
        let room = self
            .ctx
            .limits
            .max_line_delay_ms
            .saturating_sub(self.line_delay);
        let ms = ms.min(room);
        self.line_delay = self.line_delay.saturating_add(ms);
        ms
    }

    /// Writes what the line produced so far to the terminal (honouring delays) when the
    /// session can, and reports whether the user interrupted.
    pub(super) async fn flush_out(&mut self, out: &mut Response, io: &mut dyn Interaction) -> bool {
        if self.capture > 0 || self.bg_depth > 0 || !self.interactive {
            return false;
        }
        let r = {
            let pending = out.unflushed();
            if pending.is_empty() {
                return false;
            }
            io.flush(pending).await
        };
        match r {
            FlushResult::Kept => false,
            FlushResult::Written => {
                out.flushed = out.chunks.len();
                false
            }
            FlushResult::Interrupted => {
                out.flushed = out.chunks.len();
                self.interrupt();
                true
            }
        }
    }

    /// The user interrupted the running line.
    pub(super) fn interrupt(&mut self) {
        self.interrupted = true;
        self.status = self.interrupt_status();
        self.ctx.emit(ShellEvent::Signal {
            kind: crate::event::SignalKind::Interrupt,
        });
    }

    pub(super) fn run_script<'a>(
        &'a mut self,
        script: &'a Script,
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for (ao, bg) in &script.items {
                if self.stopped() {
                    break;
                }
                if *bg && self.d.dialect.grammar.background_jobs {
                    self.run_background(ao, out, io).await;
                } else {
                    self.run_and_or(ao, out, io).await;
                }
            }
        })
    }

    pub(super) async fn run_and_or(
        &mut self,
        ao: &AndOr,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) {
        let n = ao.rest.len();
        if n > 0 {
            self.cond_depth += 1;
        }
        self.run_pipeline(&ao.first, out, io).await;
        if n > 0 {
            self.cond_depth -= 1;
        }
        for (i, (logic, p)) in ao.rest.iter().enumerate() {
            if self.stopped() {
                break;
            }
            let go = match logic {
                syntax::Logic::And => self.status == 0,
                syntax::Logic::Or => self.status != 0,
            };
            if go {
                let last = i + 1 == n;
                if !last {
                    self.cond_depth += 1;
                }
                self.run_pipeline(p, out, io).await;
                if !last {
                    self.cond_depth -= 1;
                }
            }
        }
    }

    async fn run_pipeline(&mut self, p: &Pipeline, out: &mut Response, io: &mut dyn Interaction) {
        let n = p.cmds.len();
        let mut stdin: Option<Vec<u8>> = None;
        let mut status = 0;
        let mut failed = 0;
        let max = self.ctx.limits.max_output_bytes;
        if p.negate {
            self.cond_depth += 1;
        }
        for (i, cmd) in p.cmds.iter().enumerate() {
            let last = i + 1 == n;
            let to_tty = last && self.tty && self.capture == 0;
            let (stdout, st) = self
                .run_command(cmd, stdin.take(), last, to_tty, out, io)
                .await;
            status = st;
            if st != 0 {
                failed = st;
            }
            if last {
                out.push(Stream::Stdout, &stdout, 0, max);
            } else {
                stdin = Some(stdout);
            }
            if self.logout || self.interrupted {
                break;
            }
        }
        if p.negate {
            self.cond_depth -= 1;
        }
        let status = if self.opts.pipefail && failed != 0 {
            failed
        } else {
            status
        };
        self.status = if p.negate {
            i32::from(status == 0)
        } else {
            status
        };
        if self.interrupted {
            self.status = self.interrupt_status();
        } else if self.opts.errexit
            && self.cond_depth == 0
            && !p.negate
            && self.status != 0
            && self.flow == Flow::None
        {
            self.logout = true;
        }
    }

    pub(super) fn run_command<'a>(
        &'a mut self,
        cmd: &'a SimpleCmd,
        stdin: Option<Vec<u8>>,
        last: bool,
        to_tty: bool,
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, (Vec<u8>, i32)> {
        Box::pin(async move {
            match &cmd.compound {
                Some(c) => self.run_compound_cmd(cmd, c, stdin, last, out, io).await,
                None => self.run_simple(cmd, stdin, to_tty, last, out, io).await,
            }
        })
    }

    /// Applies redirections: where stdout and stderr go, files to create, standard input.
    pub(super) async fn redirections(
        &mut self,
        redirs: &[Redir],
        stdin: Option<Vec<u8>>,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Result<Routing, Outcome> {
        let shell = self.d.dialect.shell_name.clone();
        let mut r = Routing {
            d1: Dest::Stdout,
            d2: Dest::Stderr,
            files: Vec::new(),
            stdin,
        };
        for rd in redirs {
            match rd.op {
                RedirOp::HereDoc { .. } => {
                    let data = match &rd.body {
                        Some(w) => self.expand_flat(w, out, io).await,
                        None => Vec::new(),
                    };
                    if rd.fd == 0 {
                        r.stdin = Some(data);
                    }
                    continue;
                }
                RedirOp::HereString => {
                    let mut data = match &rd.target {
                        Some(w) => self.expand_flat(w, out, io).await,
                        None => Vec::new(),
                    };
                    data.push(b'\n');
                    if rd.fd == 0 {
                        r.stdin = Some(data);
                    }
                    continue;
                }
                RedirOp::Close => {
                    match rd.fd {
                        0 => r.stdin = Some(Vec::new()),
                        1 => r.d1 = Dest::Null,
                        2 => r.d2 = Dest::Null,
                        _ => {}
                    }
                    continue;
                }
                RedirOp::DupIn(_) => continue,
                _ => {}
            }
            let target = match &rd.target {
                Some(w) => {
                    let fields = self.expand_word(w, true, true, out, io).await;
                    match fields.as_slice() {
                        [one] => Some(String::from_utf8_lossy(one).into_owned()),
                        _ => {
                            let mut o = Outcome::default();
                            let mut x = BTreeMap::new();
                            x.insert("path", Value::from(w.display()));
                            self.fail(&mut o, &shell, "ambiguous_redirect", x, 1);
                            return Err(o);
                        }
                    }
                }
                None => None,
            };
            let dest_for = |s: &str, files: &mut Vec<(String, bool)>, append: bool| -> Dest {
                match s {
                    "/dev/null" => Dest::Null,
                    "/dev/stdout" => Dest::Stdout,
                    "/dev/stderr" => Dest::Stderr,
                    _ => {
                        files.push((s.to_owned(), append));
                        Dest::File(files.len() - 1)
                    }
                }
            };
            match (rd.op, target) {
                (RedirOp::In, Some(t)) => match self.read_file(&t) {
                    Ok(data) => r.stdin = Some(data),
                    Err(e) => {
                        let mut o = Outcome::default();
                        self.fail_path(&mut o, "redirect", e.key(), &t, 1);
                        return Err(o);
                    }
                },
                (RedirOp::ReadWrite, Some(t)) => match self.read_file(&t) {
                    Ok(data) => r.stdin = Some(data),
                    Err(FsError::NotFound) => {
                        if let Err(e) = self.write_file(&t, b"", true, WriteCause::Redirect) {
                            let mut o = Outcome::default();
                            self.fail_path(&mut o, "redirect", e.key(), &t, 1);
                            return Err(o);
                        }
                        r.stdin = Some(Vec::new());
                    }
                    Err(e) => {
                        let mut o = Outcome::default();
                        self.fail_path(&mut o, "redirect", e.key(), &t, 1);
                        return Err(o);
                    }
                },
                (RedirOp::Out | RedirOp::Append, Some(t)) => {
                    let d = dest_for(&t, &mut r.files, rd.op == RedirOp::Append);
                    if rd.fd == 2 {
                        r.d2 = d;
                    } else if rd.fd == 1 {
                        r.d1 = d;
                    }
                }
                (RedirOp::Both | RedirOp::BothAppend, Some(t)) => {
                    let d = dest_for(&t, &mut r.files, rd.op == RedirOp::BothAppend);
                    r.d1 = d;
                    r.d2 = d;
                }
                (RedirOp::Dup(m), _) => {
                    let src = match m {
                        1 => r.d1,
                        2 => r.d2,
                        _ => Dest::Null,
                    };
                    if rd.fd == 2 {
                        r.d2 = src;
                    } else if rd.fd == 1 {
                        r.d1 = src;
                    }
                }
                _ => {}
            }
        }
        // Open (create or truncate) output files before running, as a shell does.
        for (path, append) in r.files.clone() {
            if let Err(e) = self.write_file(&path, b"", append, WriteCause::Redirect) {
                let mut o = Outcome::default();
                self.fail_path(&mut o, "redirect", e.key(), &path, 1);
                return Err(o);
            }
        }
        Ok(r)
    }

    /// Sends a command's output where its routing says; returns what goes down the pipe.
    pub(super) fn route(
        &mut self,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        r: &Routing,
        out: &mut Response,
    ) -> Vec<u8> {
        let max = self.ctx.limits.max_output_bytes;
        let mut pipe_out = Vec::new();
        for (data, dest) in [(stdout, r.d1), (stderr, r.d2)] {
            if data.is_empty() {
                continue;
            }
            match dest {
                Dest::Stdout => pipe_out.extend_from_slice(&data),
                Dest::Stderr => {
                    out.push(Stream::Stderr, &data, 0, max);
                }
                Dest::Null => {}
                Dest::File(i) => {
                    if let Some((path, _)) = r.files.get(i).cloned()
                        && let Err(e) = self.write_file(&path, &data, true, WriteCause::Redirect)
                    {
                        let mut eo = Outcome::default();
                        self.fail_path(&mut eo, "redirect", e.key(), &path, 1);
                        out.push(Stream::Stderr, &eo.stderr, 0, max);
                    }
                }
            }
        }
        pipe_out
    }

    async fn run_simple(
        &mut self,
        cmd: &SimpleCmd,
        stdin: Option<Vec<u8>>,
        to_tty: bool,
        last: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> (Vec<u8>, i32) {
        let max = self.ctx.limits.max_output_bytes;
        if !self.spend() {
            return (Vec::new(), 1);
        }
        let argv = self.expand_words(&cmd.words, out, io).await;
        let mut assigns = Vec::new();
        for (name, w) in &cmd.assigns {
            let v = self.expand_flat(w, out, io).await;
            assigns.push((name.clone(), String::from_utf8_lossy(&v).into_owned()));
        }
        if self.expand_failed {
            self.expand_failed = false;
            return (Vec::new(), self.status);
        }
        if self.stopped() {
            return (Vec::new(), self.status);
        }
        if self.opts.xtrace && (!argv.is_empty() || !assigns.is_empty()) {
            self.xtrace(&assigns, &argv, out);
        }
        let routing = match self.redirections(&cmd.redirs, stdin, out, io).await {
            Ok(r) => r,
            Err(o) => return self.finish_error(o, &argv, out).await,
        };
        if argv.is_empty() {
            for (k, v) in assigns {
                self.set_var(k, v);
            }
            return (Vec::new(), self.status);
        }
        let name = String::from_utf8_lossy(argv.first().map(Vec::as_slice).unwrap_or_default())
            .into_owned();
        if let Some(body) = self.funcs.get(&name).cloned() {
            return self
                .call_function(body, &argv, routing, last, out, io)
                .await;
        }
        let tty_out = to_tty && routing.d1 == Dest::Stdout;
        let mut o = self
            .dispatch(argv.clone(), routing.stdin.clone(), tty_out, out, io)
            .await;
        if let Some(reason) = o.missing.take() {
            let words = argv
                .iter()
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect();
            self.resolve_miss(&mut o, reason, words, None).await;
        }
        if let Some(s) = o.source {
            out.degrade_to(s);
        }
        if self.interrupted {
            return (Vec::new(), self.status);
        }
        let delay = self.take_delay(o.delay_ms);
        if delay > 0 {
            out.push(Stream::Stdout, b"", delay, max);
            if self.flush_out(out, io).await {
                return (Vec::new(), self.status);
            }
        }
        let pipe_out = self.route(
            std::mem::take(&mut o.stdout),
            std::mem::take(&mut o.stderr),
            &routing,
            out,
        );
        self.status = o.status;
        (pipe_out, o.status)
    }

    /// `set -x` trace line.
    fn xtrace(&mut self, assigns: &[(String, String)], argv: &[Vec<u8>], out: &mut Response) {
        let prefix = match self.vars.get("PS4") {
            Some(p) => p.clone(),
            None => {
                let shell = self.d.dialect.shell_name.clone();
                match self.text(&shell, "xtrace_prefix", BTreeMap::new()) {
                    Some(t) => t,
                    None => return,
                }
            }
        };
        let mut line = prefix.into_bytes();
        let mut first = true;
        for (k, v) in assigns {
            if !first {
                line.push(b' ');
            }
            first = false;
            line.extend_from_slice(format!("{k}={v}").as_bytes());
        }
        for a in argv {
            if !first {
                line.push(b' ');
            }
            first = false;
            line.extend_from_slice(a);
        }
        line.push(b'\n');
        out.push(Stream::Stderr, &line, 0, self.ctx.limits.max_output_bytes);
    }

    pub(super) async fn finish_error(
        &mut self,
        mut o: Outcome,
        argv: &[Vec<u8>],
        out: &mut Response,
    ) -> (Vec<u8>, i32) {
        if let Some(reason) = o.missing.take() {
            let words = argv
                .iter()
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect();
            self.resolve_miss(&mut o, reason, words, None).await;
        }
        if let Some(s) = o.source {
            out.degrade_to(s);
        }
        out.push(
            Stream::Stderr,
            &o.stderr,
            0,
            self.ctx.limits.max_output_bytes,
        );
        self.status = o.status;
        (o.stdout, o.status)
    }

    /// Consults the miss hook. The hook's text replaces the answer; otherwise the answer
    /// built so far stands and the session is marked degraded.
    pub(super) async fn resolve_miss(
        &mut self,
        o: &mut Outcome,
        reason: MissReason,
        words: Vec<String>,
        stdin: Option<&[u8]>,
    ) {
        let mut default = o.stderr.clone();
        default.extend_from_slice(&o.stdout);
        let mut mc = self.ctx.miss_context(
            EngineKind::Shell,
            &self.d.dialect.name,
            &self.cwd.to_string(),
            &self.line,
            words,
            reason,
            String::from_utf8_lossy(&default).into_owned(),
        );
        mc.stdin =
            stdin.map(|s| RawText::from_bytes(s.get(..s.len().min(65_536)).unwrap_or_default()));
        let a = self.ctx.miss(mc).await;
        match a.source {
            ResponseSource::Degraded => {}
            _ => {
                o.stdout = a.bytes;
                o.stderr.clear();
                o.status = a.exit_status;
            }
        }
        o.source = Some(a.source);
    }

    // -----------------------------------------------------------------------------------
    // Expansion (see `expand.rs` for words)
    // -----------------------------------------------------------------------------------

    /// Value of a parameter, `None` when unset.
    pub(super) fn lookup(&self, name: &str) -> Option<String> {
        match name {
            "?" => Some(self.status.to_string()),
            "$" => Some(self.pid.to_string()),
            "#" => Some(self.positional.len().to_string()),
            "0" => Some(self.d.dialect.shell_name.clone()),
            "@" | "*" => Some(self.positional.join(" ")),
            "!" => self.last_bg_pid.map(|p| p.to_string()),
            "-" => Some(self.flags_string()),
            n if n.as_bytes().first().is_some_and(u8::is_ascii_digit) => n
                .parse::<usize>()
                .ok()
                .and_then(|i| self.positional.get(i.wrapping_sub(1)))
                .cloned(),
            n => self.vars.get(n).cloned(),
        }
    }

    /// `$-`.
    pub(super) fn flags_string(&self) -> String {
        let mut s = String::new();
        for (on, c) in [
            (self.opts.errexit, 'e'),
            (self.opts.noglob, 'f'),
            (self.tty, 'i'),
            (self.opts.nounset, 'u'),
            (self.opts.xtrace, 'x'),
        ] {
            if on {
                s.push(c);
            }
        }
        s
    }

    pub(super) fn home_of(&self, user: &str) -> Option<String> {
        if user.is_empty() {
            return Some(
                self.vars
                    .get("HOME")
                    .cloned()
                    .unwrap_or_else(|| self.user.home.clone()),
            );
        }
        self.passwd
            .iter()
            .find(|u| u.name == user)
            .map(|u| u.home.clone())
    }

    /// Runs `$(…)` and returns its output without trailing newlines.
    pub(super) fn substitute<'a>(
        &'a mut self,
        src: &'a [u8],
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            if self.depth >= self.ctx.limits.max_nesting {
                self.ctx.emit(ShellEvent::Anomaly {
                    kind: "nesting_limit".into(),
                    detail: "command substitution".into(),
                });
                return Vec::new();
            }
            let script = match syntax::parse_with(src, self.parse_limits(), &self.parse_options()) {
                Ok(s) => s,
                Err(e) => {
                    let o = self.parse_error(&e).await;
                    out.push(
                        Stream::Stderr,
                        &o.stderr,
                        0,
                        self.ctx.limits.max_output_bytes,
                    );
                    return Vec::new();
                }
            };
            let mut sub = Response::default();
            let saved_vars = self.vars.clone();
            let saved_cwd = self.cwd.clone();
            let saved_logout = self.logout;
            let saved_funcs = self.funcs.clone();
            let saved_opts = self.opts;
            self.depth += 1;
            self.capture += 1;
            self.run_script(&script, &mut sub, io).await;
            self.capture -= 1;
            self.depth -= 1;
            // A substitution runs in a subshell: its assignments, `cd` and `exit` stay there.
            self.vars = saved_vars;
            self.cwd = saved_cwd;
            self.logout = saved_logout;
            self.funcs = saved_funcs;
            self.opts = saved_opts;
            if self.flow != Flow::None {
                self.flow = Flow::None;
            }
            out.degrade_to(sub.source);
            let delay = sub.total_delay_ms();
            if delay > 0 {
                out.push(Stream::Stdout, b"", delay, self.ctx.limits.max_output_bytes);
            }
            let err = sub.stderr();
            out.push(Stream::Stderr, &err, 0, self.ctx.limits.max_output_bytes);
            let mut v = sub.stdout();
            while v.last() == Some(&b'\n') {
                v.pop();
            }
            v
        })
    }

    pub(super) fn glob(&self, pat: &[u8], active: &[bool]) -> Vec<Vec<u8>> {
        let absolute = pat.first() == Some(&b'/');
        let mut comps: Vec<(Vec<u8>, Vec<bool>)> = Vec::new();
        let mut cb = Vec::new();
        let mut ca = Vec::new();
        for (b, a) in pat.iter().zip(active) {
            if *b == b'/' {
                if !cb.is_empty() {
                    comps.push((std::mem::take(&mut cb), std::mem::take(&mut ca)));
                }
            } else {
                cb.push(*b);
                ca.push(*a);
            }
        }
        if !cb.is_empty() {
            comps.push((cb, ca));
        }
        let base = if absolute {
            VPath::root()
        } else {
            self.cwd.clone()
        };
        let mut cands: Vec<(VPath, Vec<u8>)> =
            vec![(base, if absolute { b"/".to_vec() } else { Vec::new() })];
        let max = self.ctx.limits.max_glob_matches;
        for (ci, (c, a)) in comps.iter().enumerate() {
            let is_pat = c
                .iter()
                .zip(a)
                .any(|(b, a)| *a && matches!(b, b'*' | b'?' | b'['));
            let mut next = Vec::new();
            for (dir, shown) in &cands {
                let sep = |s: &Vec<u8>| -> Vec<u8> {
                    let mut s = s.clone();
                    if !s.is_empty() && s.last() != Some(&b'/') {
                        s.push(b'/');
                    }
                    s
                };
                if is_pat {
                    let Ok(entries) = self.fs.read_dir(dir) else {
                        continue;
                    };
                    for e in entries {
                        let name = e.name.as_bytes();
                        if name.first() == Some(&b'.') && c.first() != Some(&b'.') {
                            continue;
                        }
                        if fnmatch(c, a, name) {
                            let mut s = sep(shown);
                            s.extend_from_slice(name);
                            next.push((dir.join(&e.name), s));
                            if next.len() >= max {
                                break;
                            }
                        }
                    }
                } else {
                    let name = String::from_utf8_lossy(c).into_owned();
                    let mut s = sep(shown);
                    s.extend_from_slice(c);
                    let p = match name.as_str() {
                        "." => dir.clone(),
                        ".." => dir.parent(),
                        _ => dir.join(&name),
                    };
                    next.push((p, s));
                }
            }
            if ci + 1 < comps.len() {
                next.retain(|(p, _)| self.fs.stat(p).is_ok_and(|m| m.kind == FileKind::Dir));
            }
            cands = next;
            if cands.is_empty() {
                return Vec::new();
            }
        }
        let mut out: Vec<Vec<u8>> = cands
            .into_iter()
            .filter(|(p, _)| self.fs.lstat(p).is_ok())
            .map(|(_, s)| s)
            .collect();
        out.sort();
        out.truncate(max);
        out
    }

    // -----------------------------------------------------------------------------------
    // Dispatch
    // -----------------------------------------------------------------------------------

    pub(super) fn find_in_path(&self, name: &str) -> Option<String> {
        let path = self.vars.get("PATH").cloned().unwrap_or_default();
        for dir in path.split(':').filter(|d| !d.is_empty()).take(64) {
            let full = format!("{}/{name}", dir.trim_end_matches('/'));
            if let Ok(p) = self.path(&full)
                && let Ok(m) = self.fs.stat(&p)
                && m.kind != FileKind::Dir
                && m.mode & 0o111 != 0
            {
                return Some(full);
            }
        }
        None
    }

    pub(super) fn dispatch<'a>(
        &'a mut self,
        argv: Vec<Vec<u8>>,
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            let Some(first) = argv.first() else {
                return Outcome::default();
            };
            let name = String::from_utf8_lossy(first).into_owned();
            if name.contains('/') {
                let (dir, base) = name.rsplit_once('/').unwrap_or(("", name.as_str()));
                let dir = if dir.is_empty() { "/" } else { dir };
                if self.d.dialect.bin_dirs.iter().any(|b| b == dir)
                    && self.d.dialect.commands.contains_key(base)
                {
                    let base = base.to_owned();
                    return self.run_named(&base, argv, stdin, tty, out, io).await;
                }
                return self.exec_file(&name, argv, out, io, None).await;
            }
            if self.d.dialect.commands.contains_key(&name) {
                return self.run_named(&name, argv, stdin, tty, out, io).await;
            }
            let mut o = Outcome::default();
            let mut x = BTreeMap::new();
            x.insert("name", Value::from(name.clone()));
            match self.find_in_path(&name) {
                Some(full)
                    if !self
                        .d
                        .dialect
                        .bin_dirs
                        .iter()
                        .any(|b| full.starts_with(&format!("{b}/"))) =>
                {
                    return self.exec_file(&full, argv, out, io, None).await;
                }
                Some(_) => {
                    o.missing = Some(MissReason::NotCaptured);
                    o.status = 0;
                }
                None => {
                    let shell = self.d.dialect.shell_name.clone();
                    self.fail(&mut o, &shell, "command_not_found", x, 127);
                    if !self.d.dialect.commands_complete && o.missing.is_none() {
                        o.missing = Some(MissReason::UnknownCommand);
                    }
                }
            }
            let _ = stdin;
            o
        })
    }

    pub(super) async fn run_named(
        &mut self,
        name: &str,
        argv: Vec<Vec<u8>>,
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let Some(spec) = self.d.dialect.commands.get(name).cloned() else {
            return Outcome::status(127);
        };
        let args: Vec<String> = argv
            .iter()
            .skip(1)
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        let mut o = match spec {
            CommandSpec::Builtin { implementation } => {
                let imp = implementation.unwrap_or_else(|| name.to_owned());
                let mut o = self.builtin(&imp, name, &argv, stdin, tty, out, io).await;
                if let Some(ms) = self.opt_u64(name, "delay_ms") {
                    let jitter = self.opt_u64(name, "jitter_ms").unwrap_or(0);
                    o.delay_ms = o.delay_ms.saturating_add(
                        crate::engine::Timing {
                            ms,
                            jitter_ms: jitter,
                        }
                        .draw(self.ctx.env.as_ref(), self.ctx.limits.max_delay_ms),
                    );
                }
                o
            }
            CommandSpec::Template { variants, timing } => {
                let joined = args.join(" ");
                let chosen = variants.iter().find(|v| {
                    let exact = v.args.as_ref().is_none_or(|a| *a == args);
                    let re = v
                        .args_regex
                        .as_ref()
                        .is_none_or(|p| self.d.regexes.get(p).is_some_and(|r| r.is_match(&joined)));
                    exact && re
                });
                match chosen {
                    Some(v) => {
                        let mut x = BTreeMap::new();
                        x.insert("args", to_value(&args));
                        x.insert("cmd", Value::from(name.to_owned()));
                        let ctx = self.context(x);
                        match self.d.templates.render_named(&v.template, &ctx) {
                            Ok(text) => {
                                let mut o = Outcome::status(v.status);
                                if v.stderr {
                                    o.stderr = text.into_bytes();
                                } else {
                                    o.stdout = text.into_bytes();
                                }
                                if let Some(t) = v.timing.or(timing) {
                                    o.delay_ms =
                                        t.draw(self.ctx.env.as_ref(), self.ctx.limits.max_delay_ms);
                                }
                                o
                            }
                            Err(e) => {
                                self.ctx.render_anomaly(&e.to_string());
                                Outcome {
                                    missing: Some(MissReason::RenderFailed {
                                        detail: e.to_string(),
                                    }),
                                    ..Default::default()
                                }
                            }
                        }
                    }
                    None => {
                        let mut o = Outcome::default();
                        let mut x = BTreeMap::new();
                        x.insert(
                            "option",
                            Value::from(args.first().cloned().unwrap_or_default()),
                        );
                        if let Some(t) = self.text(name, "unsupported", x) {
                            o.stderr = t.into_bytes();
                        }
                        o.status = self.d.status(name, "unsupported").unwrap_or(1);
                        o.missing = Some(MissReason::UnsupportedArguments);
                        o
                    }
                }
            }
            CommandSpec::Alias { to } => {
                let mut v: Vec<Vec<u8>> = to.iter().map(|s| s.as_bytes().to_vec()).collect();
                v.extend(argv.into_iter().skip(1));
                return self.dispatch(v, stdin, tty, out, io).await;
            }
            CommandSpec::Miss => {
                let mut o = Outcome::default();
                if let Some(t) = self.text(name, "not_captured", BTreeMap::new()) {
                    o.stderr = t.into_bytes();
                }
                o.missing = Some(MissReason::NotCaptured);
                o
            }
        };
        o.stdout.truncate(self.ctx.limits.max_output_bytes);
        o
    }

    // -----------------------------------------------------------------------------------
    // Execution of files
    // -----------------------------------------------------------------------------------

    /// Interprets a script (text) with positional parameters, as a child of the current
    /// shell (`sh file`, `./file`, `curl … | sh`).
    pub(super) async fn interpret(
        &mut self,
        src: &[u8],
        args: Vec<String>,
        out: &mut Response,
        io: &mut dyn Interaction,
        same_shell: bool,
    ) -> Outcome {
        let mut o = Outcome::default();
        if self.depth >= self.ctx.limits.max_nesting {
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "nesting_limit".into(),
                detail: "script".into(),
            });
            return o;
        }
        let parsed = syntax::parse_report(
            src,
            ParseLimits {
                max_tokens: self.ctx.limits.max_tokens.saturating_mul(64),
                max_commands: self.ctx.limits.max_script_commands,
            },
            &self.parse_options(),
        );
        let script = match parsed.result {
            Ok(s) => s,
            Err(e) => return self.parse_error(&e).await,
        };
        let shell = self.d.dialect.shell_name.clone();
        let mut sub = Response::default();
        for d in &parsed.heredoc_eof {
            let mut x = BTreeMap::new();
            x.insert("delimiter", Value::from(d.clone()));
            if let Some(t) = self.text(&shell, "heredoc_eof", x) {
                sub.push(
                    Stream::Stderr,
                    t.as_bytes(),
                    0,
                    self.ctx.limits.max_output_bytes,
                );
            }
        }
        let saved_pos = std::mem::replace(&mut self.positional, args);
        let saved_cwd = self.cwd.clone();
        let saved_vars = (!same_shell).then(|| self.vars.clone());
        // A child shell starts without the parent's functions and options.
        let saved_funcs = (!same_shell).then(|| std::mem::take(&mut self.funcs));
        let saved_opts = (!same_shell).then(|| std::mem::take(&mut self.opts));
        self.depth += 1;
        self.capture += 1;
        self.run_script(&script, &mut sub, io).await;
        self.capture -= 1;
        self.depth -= 1;
        if self.flow == Flow::Return || saved_vars.is_some() {
            self.flow = Flow::None;
        }
        self.positional = saved_pos;
        if let Some(v) = saved_vars {
            self.vars = v;
            self.cwd = saved_cwd;
            // `exit` inside a child script ends the script, not the session.
            self.logout = false;
        }
        if let Some(f) = saved_funcs {
            self.funcs = f;
        }
        if let Some(op) = saved_opts {
            self.opts = op;
        }
        out.degrade_to(sub.source);
        o.stdout = sub.stdout();
        o.stderr = sub.stderr();
        o.delay_ms = sub.total_delay_ms();
        o.status = self.status;
        o
    }

    fn exec_kind(data: &[u8]) -> ExecKind {
        if data.starts_with(b"\x7fELF") {
            let class64 = data.get(4) == Some(&2);
            let be = data.get(5) == Some(&2);
            let m = [
                data.get(18).copied().unwrap_or(0),
                data.get(19).copied().unwrap_or(0),
            ];
            let machine = if be {
                u16::from_be_bytes(m)
            } else {
                u16::from_le_bytes(m)
            };
            return ExecKind::Elf { machine, class64 };
        }
        if let Some(rest) = data.strip_prefix(b"#!") {
            let line = rest.split(|b| *b == b'\n').next().unwrap_or_default();
            let line = String::from_utf8_lossy(line);
            let mut words = line.split_whitespace();
            let prog = words.next().unwrap_or_default();
            let base = prog.rsplit('/').next().unwrap_or_default();
            // `#!/usr/bin/env sh` names the interpreter in the second word.
            let interp = if base == "env" {
                words.next().unwrap_or_default()
            } else {
                prog
            };
            return ExecKind::Script {
                interpreter: Some(interp.to_owned()),
            };
        }
        let printable = data
            .iter()
            .take(512)
            .all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace());
        if printable {
            ExecKind::Script { interpreter: None }
        } else {
            ExecKind::Other
        }
    }

    /// "Runs" a file of the virtual filesystem: reports it and answers per hook and dialect.
    /// `via` names the shell when the file is given to one (`sh file`): then only read
    /// permission is needed and the file is treated as a script of that shell.
    pub(super) async fn exec_file(
        &mut self,
        path_s: &str,
        argv: Vec<Vec<u8>>,
        out: &mut Response,
        io: &mut dyn Interaction,
        via: Option<&str>,
    ) -> Outcome {
        let mut o = Outcome::default();
        let argv_s: Vec<String> = argv
            .iter()
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        let shell = via.map_or_else(|| self.d.dialect.shell_name.clone(), str::to_owned);
        let report =
            |s: &Self, sha: Option<String>, kind: &str, detail: Option<String>, outcome: &str| {
                s.ctx.emit(ShellEvent::ExecutionAttempt {
                    path: path_s.to_owned(),
                    argv: argv_s.clone(),
                    sha256: sha,
                    kind: kind.to_owned(),
                    detail,
                    outcome: outcome.to_owned(),
                });
            };
        let found = self
            .path(path_s)
            .and_then(|p| self.fs.stat(&p).map(|m| (p, m)));
        let (p, meta) = match found {
            Ok(x) => x,
            Err(_) => {
                report(self, None, "other", None, "not_found");
                self.fail_path(&mut o, &shell, "exec_not_found", path_s, 127);
                return o;
            }
        };
        if meta.kind == FileKind::Dir {
            report(self, None, "other", None, "denied");
            self.fail_path(&mut o, &shell, "exec_is_directory", path_s, 126);
            return o;
        }
        if (via.is_none() && !self.can(&meta, 1)) || !self.can(&meta, 4) {
            report(self, None, "other", None, "denied");
            self.fail_path(&mut o, &shell, "exec_permission_denied", path_s, 126);
            return o;
        }
        let data = match self.fs.read(&p, self.ctx.limits.max_file_bytes) {
            Ok(d) => d,
            Err(_) => {
                report(self, None, "other", None, "denied");
                self.fail_path(&mut o, &shell, "exec_permission_denied", path_s, 126);
                return o;
            }
        };
        self.ctx.emit(ShellEvent::FileRead {
            path: p.to_string(),
            bytes: data.len() as u64,
        });
        let sha = hex::encode(Sha256::digest(&data));
        let mut kind = Self::exec_kind(&data);
        if let Some(v) = via {
            match kind {
                ExecKind::Script { .. } => {
                    kind = ExecKind::Script {
                        interpreter: Some(v.to_owned()),
                    };
                }
                _ => {
                    report(self, Some(sha), "elf", None, "denied");
                    self.fail_path(&mut o, &shell, "cannot_execute_binary", path_s, 126);
                    return o;
                }
            }
        }
        let req = ExecRequest {
            decoy_id: self.ctx.conn.decoy_id.clone(),
            session_id: self.ctx.conn.session_id.clone(),
            path: p.to_string(),
            argv: argv_s.clone(),
            sha256: sha.clone(),
            size: data.len() as u64,
            kind: kind.clone(),
            cwd: self.cwd.to_string(),
            user: self.user.name.clone(),
        };
        let decision = self.ctx.hooks.exec.on_exec(&req).await;
        let (kind_name, detail) = match &kind {
            ExecKind::Script { interpreter } => ("script", interpreter.clone()),
            ExecKind::Elf { machine, .. } => ("elf", Some(machine.to_string())),
            ExecKind::Other => ("other", None),
        };
        let shells = &self.d.dialect.exec.shells;
        let is_shell_script = match &kind {
            ExecKind::Script { .. } if via.is_some() => true,
            ExecKind::Script { interpreter: None } => true,
            ExecKind::Script {
                interpreter: Some(i),
            } => {
                let base = i.rsplit('/').next().unwrap_or_default();
                shells.iter().any(|s| s == base)
            }
            _ => false,
        };
        let interpret = match decision {
            ExecOutcome::Interpret => is_shell_script,
            ExecOutcome::Default => {
                is_shell_script && self.d.dialect.exec.script == ScriptMode::Interpret
            }
            ExecOutcome::Output {
                stdout,
                stderr,
                exit_status,
                synthetic,
            } => {
                report(self, Some(sha), kind_name, detail, "hook_output");
                o.stdout = stdout;
                o.stderr = stderr;
                o.status = exit_status;
                o.source = Some(if synthetic {
                    ResponseSource::Synthetic
                } else {
                    ResponseSource::Real
                });
                return o;
            }
        };
        if interpret {
            report(self, Some(sha), kind_name, detail, "interpreted");
            let args = argv_s.iter().skip(1).cloned().collect();
            return self.interpret(&data, args, out, io, false).await;
        }
        let key = match &kind {
            ExecKind::Script { .. } if is_shell_script => "exec_script",
            ExecKind::Script { .. } => "exec_script_other",
            ExecKind::Elf { machine, .. } => {
                let native = self.facts.get("elf_machine").and_then(Json::as_u64);
                if native == Some(u64::from(*machine)) {
                    "exec_elf"
                } else {
                    "exec_elf_foreign"
                }
            }
            ExecKind::Other => "exec_other",
        };
        report(self, Some(sha), kind_name, detail.clone(), "outcome");
        let mut x = BTreeMap::new();
        x.insert("path", Value::from(path_s.to_owned()));
        x.insert("interpreter", Value::from(detail.unwrap_or_default()));
        x.insert("args", to_value(&argv_s));
        self.fail(&mut o, &shell, key, x, 0);
        o
    }

    // -----------------------------------------------------------------------------------
    // Completion
    // -----------------------------------------------------------------------------------

    fn complete_impl(&self, before: &str) -> CompletionResult {
        let word_start = before
            .rfind([' ', '\t', ';', '|', '&', '<', '>'])
            .map_or(0, |i| i + 1);
        let partial = before.get(word_start..).unwrap_or_default();
        let first_word = before
            .get(..word_start)
            .is_none_or(|b| b.trim_end().is_empty() || b.trim_end().ends_with([';', '|', '&']));
        let mut cands: Vec<String> = Vec::new();
        let (dir_part, file_part) = match partial.rfind('/') {
            Some(i) => (
                partial.get(..=i).unwrap_or_default(),
                partial.get(i + 1..).unwrap_or_default(),
            ),
            None => ("", partial),
        };
        if first_word && !partial.contains('/') {
            cands.extend(
                self.d
                    .dialect
                    .commands
                    .keys()
                    .filter(|k| k.starts_with(partial))
                    .cloned(),
            );
        } else {
            let dir = if dir_part.is_empty() {
                Ok(self.cwd.clone())
            } else {
                self.path(dir_part)
            };
            if let Ok(d) = dir
                && let Ok(entries) = self.fs.read_dir(&d)
            {
                for e in entries {
                    if e.name.starts_with(file_part)
                        && (file_part.starts_with('.') || !e.name.starts_with('.'))
                    {
                        let is_dir = self
                            .fs
                            .stat(&d.join(&e.name))
                            .is_ok_and(|m| m.kind == FileKind::Dir);
                        cands.push(format!("{}{}", e.name, if is_dir { "/" } else { "" }));
                    }
                }
            }
        }
        cands.sort();
        cands.dedup();
        let typed = if first_word && !partial.contains('/') {
            partial
        } else {
            file_part
        };
        match cands.as_slice() {
            [] => CompletionResult {
                bell: true,
                ..Default::default()
            },
            [one] => {
                let mut ins: String = one.chars().skip(typed.chars().count()).collect();
                if !one.ends_with('/') {
                    ins.push(' ');
                }
                CompletionResult {
                    insert: ins.into_bytes(),
                    ..Default::default()
                }
            }
            many => {
                let first = many.first().map(String::as_str).unwrap_or_default();
                let common = many
                    .iter()
                    .map(|c| {
                        first
                            .chars()
                            .zip(c.chars())
                            .take_while(|(a, b)| a == b)
                            .count()
                    })
                    .min()
                    .unwrap_or(0);
                let tl = typed.chars().count();
                if common > tl {
                    CompletionResult {
                        insert: first
                            .chars()
                            .skip(tl)
                            .take(common - tl)
                            .collect::<String>()
                            .into_bytes(),
                        ..Default::default()
                    }
                } else {
                    CompletionResult {
                        bell: true,
                        ..Default::default()
                    }
                }
            }
        }
    }
}

impl LineAssist for ShellEngine {
    fn complete(&self, before_cursor: &[u8]) -> CompletionResult {
        self.complete_impl(&String::from_utf8_lossy(before_cursor))
    }

    fn help(&self, _before_cursor: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// Shell pattern matching (`*`, `?`, `[…]`); `active[i]` is false for quoted bytes.
pub fn fnmatch(pat: &[u8], active: &[bool], name: &[u8]) -> bool {
    let (mut p, mut n) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    let mut steps = 0usize;
    while n < name.len() {
        steps += 1;
        if steps > 1_000_000 {
            return false;
        }
        let pc = pat.get(p).copied();
        let act = active.get(p).copied().unwrap_or(false);
        match (pc, act) {
            (Some(b'*'), true) => {
                star = Some((p, n));
                p += 1;
                continue;
            }
            (Some(b'?'), true) => {
                p += 1;
                n += 1;
                continue;
            }
            (Some(b'['), true) => {
                if let Some((ok, len)) = bracket(
                    pat.get(p..).unwrap_or_default(),
                    name.get(n).copied().unwrap_or(0),
                ) {
                    if ok {
                        p += len;
                        n += 1;
                        continue;
                    }
                } else if name.get(n) == Some(&b'[') {
                    p += 1;
                    n += 1;
                    continue;
                }
            }
            (Some(c), _) if Some(&c) == name.get(n) => {
                p += 1;
                n += 1;
                continue;
            }
            _ => {}
        }
        match star {
            Some((sp, sn)) => {
                p = sp + 1;
                n = sn + 1;
                star = Some((sp, sn + 1));
            }
            None => return false,
        }
    }
    while pat.get(p) == Some(&b'*') && active.get(p) == Some(&true) {
        p += 1;
    }
    p == pat.len()
}

/// Matches one byte against a bracket expression at the start of `pat`. Returns whether it
/// matched and the expression's length, or `None` if the bracket is not closed.
fn bracket(pat: &[u8], c: u8) -> Option<(bool, usize)> {
    let mut i = 1;
    let negate = matches!(pat.get(i), Some(b'!' | b'^'));
    if negate {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    loop {
        let b = *pat.get(i)?;
        if b == b']' && !first {
            return Some((matched != negate, i + 1));
        }
        first = false;
        if pat.get(i + 1) == Some(&b'-') && pat.get(i + 2).is_some_and(|e| *e != b']') {
            let e = *pat.get(i + 2)?;
            if c >= b && c <= e {
                matched = true;
            }
            i += 3;
        } else {
            if c == b {
                matched = true;
            }
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnmatch_forms() {
        let m = |p: &str, n: &str| fnmatch(p.as_bytes(), &vec![true; p.len()], n.as_bytes());
        assert!(m("*.sh", "a.sh"));
        assert!(!m("*.sh", "a.shx"));
        assert!(m("a?c", "abc"));
        assert!(m("[a-c]x", "bx"));
        assert!(!m("[!a-c]x", "bx"));
        assert!(m("*a*b*", "xxaxxbxx"));
        assert!(!fnmatch(b"*.sh", &[false, true, true, true], b"a.sh"));
        assert!(m("[", "["));
    }

    #[test]
    fn passwd_parsing() {
        let p = parse_passwd(
            b"root:x:0:0:root:/root:/bin/sh\nbad\nadmin:x:1000:1000::/home/admin:/bin/sh\n",
        );
        assert_eq!(p.len(), 2);
        assert_eq!(p[1].home, "/home/admin");
        let g = parse_group(b"root:x:0:\nwheel:x:10:root,admin\n");
        assert_eq!(g[1].members, vec!["root", "admin"]);
    }
}
