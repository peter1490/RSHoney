//! The `cmd.exe` engine: state, expansion, paths, execution, redirections, `if`, `for`.

use std::collections::BTreeMap;
use std::sync::Arc;

use indexmap::IndexMap;
use minijinja::value::Value;
use rsh_base::BoxFuture;
use sha2::{Digest, Sha256};

use super::dialect::{CmdPersona, CompiledCmd};
use super::parse::{
    self, Cmd, CmpOp, Cond, ForCmd, ForKind, IfCmd, Join, Node, ParseError, Target,
};
use crate::engine::{Interaction, Response, SessionCtx, Stream};
use crate::error::DialectError;
use crate::event::{
    EngineKind, MissReason, ParsedCommand, ParsedLine, ResponseSource, ShellEvent, TermSize,
    WriteCause,
};
use crate::raw::RawText;
use crate::shell::{CommandSpec, Creator, FileKind, FileMeta, FsError, ShellFs, VPath};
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
}

impl Out {
    pub fn push(&mut self, s: Stream, b: Vec<u8>, delay: u64, max: usize) {
        if b.is_empty() && delay == 0 {
            return;
        }
        let room = max.saturating_sub(self.bytes);
        let mut b = b;
        b.truncate(room);
        self.bytes = self.bytes.saturating_add(b.len());
        self.chunks.push((s, b, delay));
    }

    pub fn extend(&mut self, o: Out, max: usize) {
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
}

impl Res {
    pub fn status(status: i32) -> Self {
        Self {
            status,
            ..Self::default()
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

/// The `cmd.exe` emulator over a virtual filesystem.
pub struct CmdEngine {
    pub(super) d: Arc<CompiledCmd>,
    pub(super) persona: CmdPersona,
    pub(super) fs: Box<dyn ShellFs>,
    pub(super) ctx: Arc<SessionCtx>,
    /// Upper-case name → (name as set, value).
    pub(super) vars: IndexMap<String, (String, String)>,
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
    pub(super) depth: usize,
    pub(super) logout: bool,
    stop: bool,
    source: Option<ResponseSource>,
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
    "cd", "echo", "set", "dir", "type", "copy", "del", "mkdir", "cls", "exit", "rem", "setlocal",
    "endlocal",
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
            vars: IndexMap::new(),
            drive: first,
            cwds: BTreeMap::new(),
            status: 0,
            echo_on: true,
            tty,
            size,
            line: Vec::new(),
            budget: 0,
            budget_reported: false,
            depth: 0,
            logout: false,
            stop: false,
            source: None,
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

    /// No completion.
    pub fn complete(&self, _before_cursor: &[u8]) -> CompletionResult {
        CompletionResult::default()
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
                let off = self
                    .persona
                    .facts
                    .get("tz_offset")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0);
                let tz = self
                    .persona
                    .facts
                    .get("tz_name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("UTC");
                Some(crate::timefmt::strftime(
                    self.ctx.now_secs(),
                    &fmt,
                    off,
                    tz,
                    &self.d.dialect.locale,
                ))
            }
            "CMDCMDLINE" => self.opt_str("", "cmdcmdline"),
            "CMDEXTVERSION" => self.opt_str("", "cmdextversion"),
            _ => None,
        }
    }

    /// Sets (empty value: removes) a variable. New names beyond `max_variables` are dropped.
    pub(super) fn set_var(&mut self, name: &str, value: &str) {
        let upper = name.to_ascii_uppercase();
        if value.is_empty() {
            self.vars.shift_remove(&upper);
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
        if !self.vars.contains_key(&upper) && self.vars.len() >= self.ctx.limits.max_variables {
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "variable_limit".into(),
                detail: name.to_owned(),
            });
            return;
        }
        match self.vars.get_mut(&upper) {
            Some(e) => e.1 = value,
            None => {
                self.vars.insert(upper, (name.to_owned(), value));
            }
        }
    }

    fn expand_with(&self, text: &str, delim: char) -> String {
        let lookup = |n: &str| self.get_var(n);
        let max = self
            .ctx
            .limits
            .max_line_bytes
            .saturating_mul(4)
            .max(self.ctx.limits.max_variable_bytes);
        parse::expand(text, delim, &lookup, max)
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
                match self.fs.read_dir(&v) {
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
        let mut v: Vec<(String, FileMeta)> = self
            .fs
            .read_dir(&vp)?
            .into_iter()
            .filter(|e| wild_match(pattern, &e.name))
            .take(self.ctx.limits.max_glob_matches)
            .map(|e| {
                let m = self.fs.stat(&vp.join(&e.name)).unwrap_or(e.meta);
                (e.name, m)
            })
            .collect();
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
            let (_, shown_dir) = self.locate(&dir)?;
            let mut v = Vec::new();
            for (name, m) in self.matches_in(&dir, &last)? {
                let w = shown_dir.join(&name);
                let (vp, _) = self.locate(&w)?;
                v.push((w, vp, Some(m)));
            }
            return Ok(v);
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
        let data = self.fs.read(vp, self.ctx.limits.max_file_bytes)?;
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
        if data.len() > self.ctx.limits.max_file_bytes {
            return Err(FsError::TooLarge);
        }
        let who = self.creator(0o644);
        self.fs.write(vp, data, append, who)?;
        let full = self
            .fs
            .read(vp, self.ctx.limits.max_file_bytes)
            .unwrap_or_else(|_| data.to_vec());
        self.ctx.emit(ShellEvent::FileWritten {
            path: vp.to_string(),
            bytes: full.len() as u64,
            sha256: hex::encode(Sha256::digest(&full)),
            cause,
        });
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
        let mut resp = Response::default();
        let seq = self.ctx.seq();
        self.line = raw.to_vec();
        self.budget = self.ctx.limits.max_script_commands;
        self.budget_reported = false;
        self.stop = false;
        self.source = None;
        self.depth = 0;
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
        let max = self.ctx.limits.max_output_bytes;
        for (s, b, d) in out.chunks {
            let b = if self.tty { b } else { self.translate(&b) };
            if !resp.push(s, &b, d, max) {
                self.ctx.emit(ShellEvent::Anomaly {
                    kind: "output_truncated".to_owned(),
                    detail: format!("{max} bytes"),
                });
                break;
            }
        }
        if let Some(s) = self.source {
            resp.degrade_to(s);
        }
        resp.exit_status = self.status;
        resp.logout = self.logout;
        resp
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

    async fn syntax_error(&mut self, e: &ParseError) -> Out {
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
                self.ctx.emit(ShellEvent::Anomaly {
                    kind: "nesting_limit".into(),
                    detail: "cmd line".into(),
                });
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

    fn note_source(&mut self, s: ResponseSource) {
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
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "nesting_limit".into(),
                detail: "cmd".into(),
            });
            return Out::default();
        }
        let saved = (
            self.vars.clone(),
            self.cwds.clone(),
            self.drive,
            self.delayed,
        );
        if let Some(d) = delayed {
            self.delayed = d;
        }
        self.depth += 1;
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
        (self.vars, self.cwds, self.drive, self.delayed) = saved;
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
            'chains: for chain in &node.0 {
                for (join, pipe) in chain {
                    let run = match join {
                        Join::First => true,
                        Join::And => self.status == 0,
                        Join::Or => self.status != 0,
                    };
                    if !run {
                        continue;
                    }
                    let o = self.run_pipeline(pipe, stdin.clone(), io).await;
                    out.extend(o, max);
                    if self.logout || self.stop {
                        break 'chains;
                    }
                }
            }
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
        for (i, cmd) in pipe.iter().enumerate() {
            let mut o = self.run_cmd(cmd, data.take(), io).await;
            if i < last {
                data = Some(o.take_stdout());
            }
            out.extend(o, max);
            if self.logout || self.stop {
                break;
            }
        }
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
                if self.budget == 0 {
                    if !self.budget_reported {
                        self.budget_reported = true;
                        self.ctx.emit(ShellEvent::Anomaly {
                            kind: "command_budget".into(),
                            detail: format!("{} commands", self.ctx.limits.max_script_commands),
                        });
                    }
                    self.stop = true;
                    return Out::default();
                }
                self.budget -= 1;
                let text = self.expand_delayed(text);
                let (stdin, err) = self.input_redirect(redirs, stdin);
                if let Some(o) = err {
                    return o;
                }
                let r = self.run_simple(&text, stdin, io).await;
                self.status = r.status;
                let max = self.ctx.limits.max_output_bytes;
                let mut out = Out::default();
                out.push(Stream::Stdout, r.stdout, r.delay_ms, max);
                out.push(Stream::Stderr, r.stderr, 0, max);
                self.apply_redirs(out, redirs)
            }
            Cmd::Group(node, redirs) => {
                let (stdin, err) = self.input_redirect(redirs, stdin);
                if let Some(o) = err {
                    return o;
                }
                let o = self.run_node(node, stdin, io).await;
                self.apply_redirs(o, redirs)
            }
            Cmd::If(i) => self.run_if(i, stdin, io).await,
            Cmd::For(f) => self.run_for(f, io).await,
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

    /// Routes output through `>`, `>>`, `2>`, `2>&1`, `nul`, `con`.
    fn apply_redirs(&mut self, out: Out, redirs: &[parse::Redir]) -> Out {
        if redirs.iter().all(|r| r.fd == 0) {
            return out;
        }
        let mut files: Vec<(String, bool, Vec<u8>)> = Vec::new();
        let mut dest = [
            Dest::Console(Stream::Stdout),
            Dest::Console(Stream::Stdout),
            Dest::Console(Stream::Stderr),
        ];
        for r in redirs.iter().filter(|r| r.fd != 0) {
            let fd = usize::from(r.fd.min(2));
            let d = match &r.target {
                Target::Fd(n) => dest
                    .get(usize::from((*n).min(2)))
                    .cloned()
                    .unwrap_or(Dest::Null),
                Target::Path(p) if is_nul(p) => Dest::Null,
                Target::Path(p) if is_con(p) => Dest::Console(Stream::Stdout),
                Target::Path(p) => {
                    files.push((p.clone(), r.append, Vec::new()));
                    Dest::File(files.len() - 1)
                }
            };
            if let Some(slot) = dest.get_mut(fd) {
                *slot = d;
            }
        }
        let max = self.ctx.limits.max_output_bytes;
        let mut console = Out::default();
        for (s, b, delay) in out.chunks {
            let fd = if s == Stream::Stdout { 1 } else { 2 };
            match dest.get(fd).cloned().unwrap_or(Dest::Null) {
                // `2>&1` makes errors part of standard output (pipes see them).
                Dest::Console(t) => console.push(t, b, delay, max),
                Dest::Null => {
                    if delay > 0 {
                        console.push(s, Vec::new(), delay, max);
                    }
                }
                Dest::File(i) => {
                    if let Some(f) = files.get_mut(i) {
                        let room = self.ctx.limits.max_file_bytes.saturating_sub(f.2.len());
                        f.2.extend(b.into_iter().take(room));
                    }
                    if delay > 0 {
                        console.push(s, Vec::new(), delay, max);
                    }
                }
            }
        }
        // Every target is created (or truncated) even when nothing was written to it.
        let mut seen: Vec<VPath> = Vec::new();
        for (p, append, data) in files {
            let r = self.resolve(&p).and_then(|(vp, _)| {
                let again = seen.contains(&vp);
                seen.push(vp.clone());
                self.write_file(&vp, &data, append || again, WriteCause::Redirect)
            });
            if let Err(e) = r {
                let mut res = Res::default();
                self.fail_path(&mut res, "", Self::err_key(e, false), &p, 1);
                self.status = res.status;
                console.push(Stream::Stderr, res.stderr, 0, max);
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
            let mut r = match self.command_key(&clean) {
                Some(key) => match self.d.dialect.commands.get(&key).cloned() {
                    Some(CommandSpec::Builtin { implementation }) => {
                        let imp = implementation.unwrap_or_else(|| key.clone());
                        self.builtin(&imp, &key, &rest, stdin.clone(), io).await
                    }
                    Some(CommandSpec::Template { variants, timing }) => {
                        self.template_cmd(&key, &rest, &variants, timing)
                    }
                    Some(CommandSpec::Alias { to }) => {
                        let line = format!("{}{}", to.join(" "), rest);
                        if self.depth >= self.ctx.limits.max_nesting {
                            Res::status(self.status)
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
                    let mut r = Res::default();
                    let mut x = BTreeMap::new();
                    x.insert("name", Value::from(clean.clone()));
                    if let Some(t) = self.text("", "not_recognized", x) {
                        r.stderr = t.into_bytes();
                    }
                    r.status = self.d.status("", "not_recognized").unwrap_or(1);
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
        let external = |k: &str| match cmds.get(k) {
            Some(CommandSpec::Builtin { implementation }) => {
                !INTERNAL.contains(&implementation.as_deref().unwrap_or(k))
            }
            Some(_) => true,
            None => false,
        };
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
        Res::status(self.status)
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
                while ((step >= 0 && x <= end) || (step < 0 && x >= end)) && v.len() < cap {
                    v.push(vec![(f.var, x.to_string())]);
                    x = x.saturating_add(step);
                    if step == 0 && v.len() >= cap {
                        break;
                    }
                }
                v
            }
            ForKind::Lines(opts) => {
                let (items, err) = self.line_items(opts, &set, f.var, io).await;
                out.extend(err, max);
                items
            }
        };
        for bindings in iterations {
            if self.logout || self.stop {
                break;
            }
            let body = substitute(&f.body, &bindings);
            match parse::parse(
                &body,
                self.ctx.limits.max_syntax_depth,
                self.ctx.limits.max_commands_per_line,
            ) {
                Ok(node) => {
                    let o = self.run_node(&node, None, io).await;
                    out.extend(o, max);
                }
                Err(e) => {
                    let o = self.syntax_error(&e).await;
                    out.extend(o, max);
                    break;
                }
            }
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
                .filter(|(_, m)| (m.kind == FileKind::Dir) == dirs)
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
                    .filter(|(_, m)| m.kind == FileKind::Dir)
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
                            if m.kind != FileKind::Dir {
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
        let text = String::from_utf8_lossy(&text).into_owned();
        let mut items = Vec::new();
        let cap = self.ctx.limits.max_tree_entries;
        for line in text.lines().skip(o.skip) {
            let line = line.trim_end_matches('\r');
            if line.is_empty() || o.eol.is_some_and(|c| line.starts_with(c)) {
                continue;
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

/// Replaces `%v`, `%%v` and `%~v` (quotes removed) in a `for` body.
fn substitute(body: &str, bindings: &[(char, String)]) -> String {
    let chars: Vec<char> = body.chars().collect();
    let mut out = String::with_capacity(body.len());
    let mut i = 0usize;
    let value = |c: char| {
        bindings
            .iter()
            .find(|(v, _)| *v == c)
            .map(|(_, s)| s.as_str())
    };
    while let Some(&c) = chars.get(i) {
        if c != '%' {
            out.push(c);
            i += 1;
            continue;
        }
        let mut j = i + 1;
        if chars.get(j) == Some(&'%') {
            j += 1;
        }
        let tilde = chars.get(j) == Some(&'~');
        if tilde {
            j += 1;
        }
        match chars.get(j).copied().and_then(|v| value(v).map(|s| (v, s))) {
            Some((_, s)) => {
                if tilde {
                    out.push_str(s.trim_matches('"'));
                } else {
                    out.push_str(s);
                }
                i = j + 1;
            }
            None => {
                out.push(c);
                i += 1;
            }
        }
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
