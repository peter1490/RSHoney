//! The shell interpreter: expansion, pipelines, redirections and command dispatch.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use indexmap::IndexMap;
use minijinja::value::Value;
use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

use super::dialect::{CommandSpec, CompiledShell, ScriptMode};
use super::expand::ENTRY_COST;
use super::fds::{Fd, FdChanges, Fds};
use super::fs::{Appended, Creator, FileKind, FileMeta, FsError, PathError, ShellFs, VPath};
use super::input::Measured;
use super::input::is_stdin_path;
use super::input::{Stdin, StdinKind};
use super::octets;
use super::procfs::{ProcFs, Process};
use super::scope::{ProcSub, Scope};
use super::stack;
use super::syntax::{
    self, AndOr, Assign, AssignValue, Compound, ParseError, ParseLimits, ParseOptions, Pipeline,
    Program, Redir, RedirOp, Script, SimpleCmd, Word,
};
use super::unrun;
use super::vars::{Key, Saved, Vars};
use crate::engine::{FlushResult, Interaction, Response, SessionCtx, Stream};
use crate::error::DialectError;
use crate::event::{
    EngineKind, MissReason, ParsedCommand, ParsedLine, ResponseSource, ShellEvent, WriteCause,
};
use crate::hooks::{ExecKind, ExecOutcome, ExecRequest, InputAllowance};
use crate::meter::{Exhausted, Meter};
use crate::raw::RawText;
use crate::template::to_value;
use crate::term::{CompletionResult, LineAssist, TermSize};

/// What one reading of an endless device (`/dev/zero`, `/dev/urandom`) gets, when the reader
/// does not say how much it takes. Far more than the droppers that filter it for a name ask
/// for, and little enough for a line to do so many times.
pub(super) const DEVICE_CHUNK: usize = 64 * 1024;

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

/// Whether `p` names a device that never ends, and whether its bytes are random.
pub(super) fn endless(p: &VPath) -> Option<bool> {
    match p.to_string().as_str() {
        "/dev/zero" | "/dev/full" => Some(false),
        "/dev/urandom" | "/dev/random" => Some(true),
        _ => None,
    }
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
    /// A standard stream past any capture and `exec` redirection.
    Direct(Stream),
}

/// Where a command's standard streams go after its redirections.
#[derive(Clone, Debug)]
pub(super) struct Routing {
    pub d1: Dest,
    pub d2: Dest,
    pub files: Vec<(String, bool)>,
    pub stdin: Option<Vec<u8>>,
    /// What the command does to descriptors 3 to 9.
    pub fds: FdChanges,
    /// The input descriptor the command reads (`<&3`).
    pub stdin_fd: Option<u8>,
}

/// What a child shell gives back to its parent.
pub(super) struct ChildShell {
    scope: Scope,
    interactive: bool,
    locals: Vec<Vec<(String, Saved)>>,
    func_depth: usize,
    loop_depth: usize,
    killed: Option<i32>,
    in_script: bool,
    piped: bool,
    /// The parent's dialect, when the child answers in another.
    dialect: Option<Arc<CompiledShell>>,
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
    /// Ended by `kill`.
    pub killed: bool,
    /// The input line on which it was killed: it is announced after the next one.
    pub killed_line: u64,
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
    /// The dialect of the shell that is running: the session's, or a child's of another kind.
    pub(super) d: Arc<CompiledShell>,
    /// The dialect of the session's own shell.
    pub(super) login_d: Arc<CompiledShell>,
    pub(super) ctx: Arc<SessionCtx>,
    pub(super) fs: ProcFs,
    pub(super) facts: Json,
    facts_v: Value,
    data_v: Value,
    pub(super) passwd: Vec<PwEntry>,
    pub(super) groups: Vec<GrEntry>,
    pub(super) user: PwEntry,
    pub(super) cwd: VPath,
    pub(super) vars: Vars,
    pub(super) status: i32,
    pub(super) history: VecDeque<String>,
    /// Directories `pushd` remembers, the latest last.
    pub(super) dir_stack: Vec<VPath>,
    /// Programs found on `PATH` and run: name to path and number of runs (`hash`).
    pub(super) hashed: IndexMap<String, (String, u32)>,
    /// Monotonic milliseconds at which the shell started (`SECONDS`).
    pub(super) started_ms: u64,
    /// How many subshells deep the running command is.
    pub(super) subshell_level: u32,
    pub(super) pid: u32,
    pub(super) umask: u32,
    /// What `alias` made, and what the line being run sees of it.
    pub(super) aliases: Arc<IndexMap<String, String>>,
    pub(super) alias_view: Option<Arc<IndexMap<String, String>>>,
    /// Limits `ulimit` set in this shell, by flag.
    pub(super) ulimits: BTreeMap<char, String>,
    pub(super) positional: Vec<String>,
    pub(super) tty: bool,
    pub(super) size: TermSize,
    pub(super) budget: usize,
    pub(super) depth: usize,
    pub(super) capture: usize,
    pub(super) line: Vec<u8>,
    pub(super) logout: bool,
    /// The command running was started as a BusyBox applet (`busybox wget`): its texts
    /// are looked up under `busybox.` first.
    pub(super) applet: bool,
    pub(super) funcs: IndexMap<String, Arc<SimpleCmd>>,
    /// Saved values of `local` variables, one frame per function call.
    pub(super) locals: Vec<Vec<(String, Saved)>>,
    pub(super) flow: Flow,
    pub(super) loop_depth: usize,
    pub(super) func_depth: usize,
    pub(super) call_depth: usize,
    /// Standard input inherited by the commands of a compound (data, read position).
    pub(super) stdin_stack: Vec<(Arc<Vec<u8>>, usize)>,
    /// Descriptors 3 to 9 that are open.
    pub(super) fds: Fds,
    /// Output written past a capture, waiting for the capture to end.
    pub(super) escaped: Vec<(Stream, Vec<u8>)>,
    /// Output gathered on the side, for a pipe, a redirection or a substitution, was cut at
    /// the limit on this line.
    output_cut: bool,
    pub(super) jobs: Vec<Job>,
    pub(super) last_bg_pid: Option<u32>,
    pub(super) last_pid: u32,
    pub(super) bg_depth: usize,
    pub(super) bg_delay: u64,
    pub(super) line_delay: u64,
    pub(super) interrupted: bool,
    /// The rest of the line is not run: an assignment on it failed.
    pub(super) abandoned: bool,
    /// Where `getopts` is inside a group of option letters: what `OPTIND` shows, the
    /// argument and the letter.
    pub(super) getopts_at: Option<(usize, usize, usize)>,
    /// The options the next child shell starts with (`sh -e`).
    pub(super) child_opts: ShellOpts,
    pub(super) interactive: bool,
    /// What a command not typed at a prompt reads from.
    pub(super) stdin: Stdin,
    /// The command being started writes straight to the session, not to a pipe, a file or
    /// a capture.
    pub(super) stdout_through: bool,
    /// Set while a command runs whose output does not go straight to the session.
    gathered: bool,
    /// The command that wrote what is being routed, for the text of a failed write.
    writer: String,
    /// What `wc` or a checksum took from the client's stream as it arrived.
    pub(super) measured: Option<Measured>,
    /// Inodes whose times were set to a whole second (`touch -d`, `-t`): `stat` shows no
    /// fraction for them.
    pub(super) exact_times: std::collections::BTreeSet<u64>,
    /// Seconds `date -s` moved this session's clock by.
    pub(super) clock_shift: i64,
    /// The standard input of the command running, for what opens it by name.
    pub(super) stdin_file: Option<Vec<u8>>,
    /// How many bytes the command being run takes from an endless device, when it says.
    pub(super) device_want: Option<usize>,
    /// The caller's account of the input held.
    pub(super) allowance: Option<Box<dyn InputAllowance>>,
    /// The pipeline element being started is the last one.
    last_element: bool,
    pub(super) pending: Vec<u8>,
    /// Delimiter of the here-document `pending` stops in, if it stops in one.
    pending_doc: Option<String>,
    /// No more input is coming: an unfinished command is not waited for.
    ending: bool,
    pub(super) opts: ShellOpts,
    pub(super) cond_depth: usize,
    pub(super) expand_failed: bool,
    pub(super) budget_reported: bool,
    /// Downloads the line asked for so far.
    fetches: usize,
    /// The session began with a `PATH`: an unset one then finds nothing.
    has_path: bool,
    /// Trap commands by condition (`EXIT`, `INT`, `ERR`…).
    pub(super) traps: IndexMap<String, String>,
    /// Where `exec >…` sent the shell's own standard output and error.
    pub(super) redirect: Option<Routing>,
    /// `$0` of a child shell, when it is not the shell's name.
    pub(super) arg0: Option<String>,
    /// Whether the shell reading now was started for a script file.
    in_script: bool,
    /// Set for the child shell about to start for a script file.
    next_is_script: bool,
    /// The child shell being started reads its program from a pipe.
    pub(super) next_is_piped: bool,
    /// `let` is evaluating: a mistake in its arithmetic does not end the line.
    pub(super) in_let: bool,
    /// A program started by `env -i` is running.
    pub(super) env_cleared: bool,
    /// How many command substitutions, `eval`s and sourced files are being run.
    pub(super) trace_depth: usize,
    /// The shell reads its program from a pipe or a file on standard input.
    pub(super) piped: bool,
    /// The lines an interactive shell has read: some shells number their errors by it.
    input_lines: u64,
    /// The line of its source on which the command running now starts.
    at_line: u32,
    pub(super) proc_subs: Vec<ProcSub>,
    pub(super) in_trap: bool,
    /// Exit status when a signal ended the shell.
    pub(super) killed: Option<i32>,
    /// Status of the last command substitution of the current command.
    pub(super) subst_status: Option<i32>,
    /// Whether the running command writes straight to the response.
    pub(super) direct: bool,
    /// Processes of the persona's table that a signal of this session ended.
    pub(super) ended: BTreeSet<u64>,
    /// Options `shopt` changed, by name.
    pub(super) shopts: BTreeMap<String, bool>,
    /// File flags `chattr` set, by path.
    pub(super) file_flags: BTreeMap<String, String>,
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
        let mut fs = ProcFs::new(fs, pid);
        fs.owner = (user.uid, user.gid);
        fs.started = ctx.now_secs();
        fs.cwd = cwd.clone();
        fs.set_processes(
            persona
                .facts
                .get("processes")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|p| {
                    Some(Process {
                        pid: u32::try_from(p.get("pid")?.as_u64()?).ok()?,
                        comm: p.get("comm")?.as_str()?.to_owned(),
                        args: p.get("args")?.as_str()?.to_owned(),
                    })
                }),
        );
        let started_ms = u64::try_from(ctx.env.monotonic().as_millis()).unwrap_or(u64::MAX);
        let mut e = Self {
            login_d: d.clone(),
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
            vars: Vars::default(),
            status: 0,
            history: VecDeque::new(),
            dir_stack: Vec::new(),
            hashed: IndexMap::new(),
            started_ms,
            subshell_level: 0,
            pid,
            umask: persona.umask & 0o777,
            aliases: Arc::default(),
            alias_view: None,
            ulimits: BTreeMap::new(),
            positional: Vec::new(),
            tty,
            size,
            budget: 0,
            depth: 0,
            capture: 0,
            line: Vec::new(),
            logout: false,
            applet: false,
            funcs: IndexMap::new(),
            locals: Vec::new(),
            flow: Flow::None,
            loop_depth: 0,
            func_depth: 0,
            call_depth: 0,
            stdin_stack: Vec::new(),
            fds: Fds::new(),
            escaped: Vec::new(),
            output_cut: false,
            jobs: Vec::new(),
            last_bg_pid: None,
            last_pid: pid,
            bg_depth: 0,
            bg_delay: 0,
            line_delay: 0,
            interrupted: false,
            abandoned: false,
            getopts_at: None,
            child_opts: ShellOpts::default(),
            interactive: false,
            stdin: Stdin::default(),
            stdout_through: false,
            gathered: false,
            writer: String::new(),
            measured: None,
            exact_times: std::collections::BTreeSet::new(),
            clock_shift: 0,
            stdin_file: None,
            device_want: None,
            allowance: None,
            last_element: true,
            pending: Vec::new(),
            pending_doc: None,
            ending: false,
            opts: ShellOpts::default(),
            cond_depth: 0,
            expand_failed: false,
            budget_reported: false,
            fetches: 0,
            has_path: false,
            traps: IndexMap::new(),
            redirect: None,
            arg0: None,
            in_script: false,
            next_is_script: false,
            next_is_piped: false,
            in_let: false,
            env_cleared: false,
            trace_depth: 0,
            piped: false,
            input_lines: 0,
            at_line: 1,
            proc_subs: Vec::new(),
            in_trap: false,
            killed: None,
            subst_status: None,
            direct: false,
            ended: BTreeSet::new(),
            shopts: BTreeMap::new(),
            file_flags: BTreeMap::new(),
        };
        let env = e.d.dialect.env.clone();
        for (k, t) in env {
            let ctx = e.context(BTreeMap::new());
            let v =
                e.d.templates
                    .render_inline(&t, &ctx)
                    .map_err(|err| DialectError::new(format!("env.{k}"), err.to_string()))?;
            e.set_var(k.clone(), v);
            e.vars.set_exported(&k, true);
        }
        e.set_shell_variables()?;
        e.has_path = e.vars.get("PATH").is_some();
        let shell = e.d.dialect.shell_name.clone();
        let binary = e
            .find_in_path(&shell)
            .unwrap_or_else(|| format!("/bin/{shell}"));
        e.fs.shell_exe = VPath::parse(&binary).unwrap_or_default();
        e.fs.exe = e.fs.shell_exe.clone();
        Ok(e)
    }

    /// The virtual filesystem (to persist the actor's state after the session).
    pub fn fs(&self) -> &dyn ShellFs {
        &self.fs
    }

    /// Takes the filesystem back.
    pub fn into_fs(self) -> Box<dyn ShellFs> {
        self.fs.into_inner()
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

    /// `key` where the dialect has a text of that name for `cmd`, else `otherwise`.
    pub(super) fn text_key(
        &self,
        cmd: &str,
        key: &'static str,
        otherwise: &'static str,
    ) -> &'static str {
        if self.d.text(cmd, key).is_some() {
            key
        } else {
            otherwise
        }
    }

    /// Reads the virtual account files again, after a built-in changed them.
    pub(super) fn reload_accounts(&mut self) {
        let max = self.ctx.limits.max_file_bytes;
        let read = |path: &str| {
            VPath::parse(path)
                .ok()
                .and_then(|p| self.fs.read(&p, max).ok())
        };
        if let Some(passwd) = read("/etc/passwd") {
            let group = read("/etc/group");
            self.passwd = parse_passwd(&passwd);
            if let Some(group) = group {
                self.groups = parse_group(&group);
            }
        }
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
        let env: IndexMap<&str, &str> = self.vars.exported().collect();
        m.insert("env", to_value(&env));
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
        // How a shell names itself in front of its errors.
        m.insert("interactive", Value::from(self.interactive));
        if let Some(zero) = &self.arg0 {
            m.insert("zero", Value::from(zero.clone()));
        }
        m.insert("script", Value::from(self.in_script));
        m.insert("piped", Value::from(self.piped));
        m.insert("input_line", Value::from(self.input_lines.max(1)));
        m.insert("at_line", Value::from(self.at_line));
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
            self.pending_doc = None;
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
        self.pending_doc = None;
        had
    }

    /// The input ended while a command was unfinished: it is read as it stands, as a shell
    /// does at end of file (a syntax error, or a here-document ended there). `None` when
    /// nothing was pending.
    pub async fn end_of_input(&mut self, io: &mut dyn Interaction) -> Option<Response> {
        if self.pending.is_empty() {
            return None;
        }
        let src = std::mem::take(&mut self.pending);
        self.pending_doc = None;
        self.ending = true;
        let response = self.execute(&src, io).await;
        self.ending = false;
        Some(response)
    }

    /// Reports the command the session ended in the middle of, with what it would have
    /// fetched: it never runs, and is still evidence.
    pub fn flush_pending(&mut self) {
        let src = std::mem::take(&mut self.pending);
        self.pending_doc = None;
        if src.is_empty() {
            return;
        }
        let seq = self.ctx.seq();
        let commands = unrun::parsed(&src);
        self.ctx.emit(ShellEvent::CommandLine {
            seq,
            raw: RawText::from_bytes(&src),
            parsed: ParsedLine::Shell {
                commands,
                error: Some("unfinished".to_owned()),
            },
            context: self.cwd.to_string(),
        });
        self.report_unrun(&src);
    }

    /// Renders the prompt (the continuation prompt while a command is unfinished).
    pub fn prompt(&mut self) -> String {
        let ctx = self.context(BTreeMap::new());
        let src = if self.pending.is_empty() {
            self.d.dialect.prompt.clone()
        } else {
            self.d
                .dialect
                .continuation_prompt
                .clone()
                .unwrap_or_default()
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
    ///
    /// The line pays for it: the template sees the whole environment, and a session may
    /// export megabytes. A line that is over says nothing more.
    pub(super) fn text(
        &self,
        cmd: &str,
        key: &str,
        extra: BTreeMap<&'static str, Value>,
    ) -> Option<String> {
        let cmd = &*self.spoken(cmd, key);
        self.d.text(cmd, key)?;
        if !self.pay_context() {
            return Some(String::new());
        }
        self.render_text(cmd, key, extra)
    }

    /// The name under which `cmd` finds its text `key`: `busybox.<cmd>` for an applet the
    /// dialect has a text of its own for.
    pub(super) fn spoken<'a>(&self, cmd: &'a str, key: &str) -> Cow<'a, str> {
        if self.applet {
            let own = format!("busybox.{cmd}");
            if self.d.dialect.texts.contains_key(&format!("{own}.{key}")) {
                return Cow::Owned(own);
            }
        }
        Cow::Borrowed(cmd)
    }

    /// Charges what [`Self::context`] copies; false when the line must stop.
    pub(super) fn pay_context(&self) -> bool {
        let env = self.vars.exported().map(|(k, v)| k.len() + v.len()).sum();
        self.ctx.meter.work(64 + env as u64 / 16) && self.ctx.meter.build(env)
    }

    /// Pays for looking at the `n` entries of a directory, or for changing as many.
    pub(super) fn pay_entries(&self, n: usize) -> bool {
        self.ctx.meter.work(16 + (n as u64).saturating_mul(32))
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
            Some(t) => o.stderr.extend_from_slice(&octets::encode(&t)),
            None => {
                if o.missing.is_none() {
                    o.missing = Some(MissReason::MissingText {
                        key: format!("{cmd}.{key}"),
                    });
                }
            }
        }
        o.status = self
            .d
            .status(&self.spoken(cmd, key), key)
            .unwrap_or(default_status);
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
        // A pipe: what one opening read, the next does not find.
        if is_stdin_path(s)
            && let Some(data) = &mut self.stdin_file
        {
            return Ok(std::mem::take(data));
        }
        if let Some(p) = self.proc_sub(s) {
            return Ok(std::mem::take(&mut p.data));
        }
        if self.exhausted() {
            return Err(FsError::TooLarge);
        }
        let p = self.path(s)?;
        let m = self.fs.stat(&p)?;
        if m.kind == FileKind::Dir {
            return Err(FsError::IsADirectory);
        }
        if !self.can(&m, 4) {
            return Err(FsError::PermissionDenied);
        }
        let max = self.ctx.limits.max_file_bytes;
        if m.kind == FileKind::CharDevice
            && let Some(random) = endless(&p)
        {
            let want = self.device_want.unwrap_or(DEVICE_CHUNK).min(max);
            return self.device_bytes(want, random).ok_or(FsError::TooLarge);
        }
        // Charged before the bytes are copied: a read the line cannot afford fails.
        if !self
            .ctx
            .meter
            .build(usize::try_from(m.size).map_or(max, |n| n.min(max)))
        {
            return Err(FsError::TooLarge);
        }
        let data = self.fs.read(&p, max)?;
        self.ctx.meter.work(data.len() as u64 / 64);
        self.ctx.emit(ShellEvent::FileRead {
            path: p.to_string(),
            bytes: data.len() as u64,
        });
        Ok(data)
    }

    /// Writes a file as the session user, reporting the write with the resulting hash.
    /// `n` bytes of an endless device: zeros, or bytes from the environment's randomness.
    /// `None` when the line cannot afford them.
    pub(super) fn device_bytes(&self, n: usize, random: bool) -> Option<Vec<u8>> {
        if !self.ctx.meter.build(n) || !self.ctx.meter.work(n as u64 / 64) {
            return None;
        }
        let mut data = vec![0u8; n];
        if random {
            for chunk in data.chunks_mut(32) {
                let bytes: [u8; 32] = rsh_base::random_array(self.ctx.env.as_ref());
                for (to, from) in chunk.iter_mut().zip(bytes) {
                    *to = from;
                }
            }
        }
        Some(data)
    }

    pub(super) fn write_file(
        &mut self,
        s: &str,
        data: &[u8],
        append: bool,
        cause: WriteCause,
    ) -> Result<VPath, FsError> {
        let p = self.path(s)?;
        let max = self.ctx.limits.max_file_bytes;
        if let Some(sub) = self.proc_sub(s) {
            if sub.sink.is_some() {
                let room = max.saturating_sub(sub.data.len());
                sub.data
                    .extend_from_slice(data.get(..data.len().min(room)).unwrap_or_default());
            }
            return Ok(p);
        }
        if data.len() > max || self.exhausted() {
            return Err(FsError::TooLarge);
        }
        let mut existed = false;
        match self.fs.stat(&p) {
            Ok(m) => {
                existed = true;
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
        self.ctx.meter.work(data.len() as u64 / 64);
        let written = if append {
            self.fs.append(&p, data, max, who)?
        } else {
            self.fs.write(&p, data, false, who)?;
            Appended {
                size: data.len() as u64,
                sha256: Some(Sha256::digest(data).into()),
            }
        };
        // `>> f` opens the file with nothing to add yet: only a new file is news.
        if !(append && existed && data.is_empty()) {
            self.ctx.report_write(p.to_string(), written, cause);
        }
        Ok(p)
    }

    /// Charges the reading of a whole file; false when the line must stop.
    pub(super) fn pay_read(&self, p: &VPath) -> bool {
        let size = self.fs.stat(p).map_or(0, |m| m.size);
        let size = usize::try_from(size)
            .unwrap_or(usize::MAX)
            .min(self.ctx.limits.max_file_bytes);
        self.ctx.meter.work(size as u64 / 64) && self.ctx.meter.build(size)
    }

    /// A file as it is, for a write report. It is read even when that ends the line: what
    /// was moved is evidence. Callers that report several files stop at the budget.
    pub(super) fn described(&self, p: &VPath) -> Appended {
        self.pay_read(p);
        match self.fs.read(p, self.ctx.limits.max_file_bytes) {
            Ok(d) => Appended {
                size: d.len() as u64,
                sha256: Some(Sha256::digest(&d).into()),
            },
            Err(_) => Appended {
                size: self.fs.stat(p).map_or(0, |m| m.size),
                sha256: None,
            },
        }
    }

    /// Reports the new name of something moved; a directory has no content to hash.
    pub(super) fn report_moved(&self, to: &VPath) {
        if self.fs.stat(to).is_ok_and(|m| m.kind == FileKind::Dir) {
            self.ctx.emit(ShellEvent::FileWritten {
                path: to.to_string(),
                bytes: 0,
                sha256: String::new(),
                cause: WriteCause::Move,
            });
        } else {
            self.ctx
                .report_write(to.to_string(), self.described(to), WriteCause::Move);
        }
    }

    // -----------------------------------------------------------------------------------
    // Entry points
    // -----------------------------------------------------------------------------------

    /// What an exec request carries is a script, however short; a typed line is not.
    pub(super) fn parse_limits(&self) -> ParseLimits {
        if !self.interactive {
            return self.script_limits();
        }
        ParseLimits {
            max_tokens: self.ctx.limits.max_tokens,
            max_commands: self.ctx.limits.max_commands_per_line,
        }
    }

    /// The bounds of a script file or `sh -c` string.
    pub(super) fn script_limits(&self) -> ParseLimits {
        ParseLimits {
            max_tokens: self.ctx.limits.max_script_tokens,
            max_commands: self.ctx.limits.max_script_commands,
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
                    let mut words: Vec<String> = c.assigns.iter().map(Assign::display).collect();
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
            Compound::Select { .. } => "select",
            Compound::Case { .. } => "case",
            Compound::Function { .. } => "function",
            Compound::Arith(_) => "((",
            Compound::Cond(_) => "[[",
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
            Compound::For { body, .. }
            | Compound::ArithFor { body, .. }
            | Compound::Select { body, .. } => {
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
            Compound::Arith(_) | Compound::Cond(_) => {}
        }
    }

    /// Whether `raw` is one more line of the here-document being read: any line that is not
    /// its delimiter, which only `<<-` lets tabs precede. Such a line needs no parsing.
    fn extends_document(&self, raw: &[u8]) -> bool {
        self.interactive
            && self.pending.len().saturating_add(raw.len()) < self.ctx.limits.max_plain_line_bytes
            && self.pending_doc.as_ref().is_some_and(|delimiter| {
                let tabs = raw.iter().take_while(|c| **c == b'\t').count();
                String::from_utf8_lossy(raw.get(tabs..).unwrap_or_default()) != delimiter.as_str()
            })
    }

    /// Answers one command line.
    pub async fn execute(&mut self, raw: &[u8], io: &mut dyn Interaction) -> Response {
        stack::Measured(Box::pin(self.execute_line(raw, io))).await
    }

    async fn execute_line(&mut self, raw: &[u8], io: &mut dyn Interaction) -> Response {
        let mut resp = Response::default();
        let Some(typed) = self.expand_typed(raw, &mut resp) else {
            return resp;
        };
        let raw = typed.as_ref();
        if self.extends_document(raw) {
            self.pending.push(b'\n');
            self.pending.extend_from_slice(raw);
            resp.exit_status = self.status;
            return resp;
        }
        if self.interactive {
            self.input_lines = self.input_lines.saturating_add(1);
        }
        let document = self.pending_doc.take().is_some();
        let src: Vec<u8> = if self.pending.is_empty() {
            raw.to_vec()
        } else {
            let mut p = std::mem::take(&mut self.pending);
            p.push(b'\n');
            p.extend_from_slice(raw);
            p
        };
        // An unfinished command is read again whole with each line: the session pays.
        self.ctx.meter.work(src.len() as u64);
        let report = syntax::parse_program(&src, self.parse_limits(), &self.parse_options());
        let in_document = report.incomplete == Some("here-document");
        let limit = if in_document || document {
            self.ctx.limits.max_plain_line_bytes
        } else {
            self.ctx.limits.max_pending_input
        };
        // Every shell waits for the rest of an unfinished command; a dialect without a
        // continuation prompt shows none.
        if self.interactive
            && !self.ending
            && report.incomplete.is_some()
            && src.len() <= limit
            && !self.ctx.meter.session_spent()
        {
            self.pending = src;
            if in_document {
                self.pending_doc = report.heredoc_eof.into_iter().next();
            }
            resp.exit_status = self.status;
            return resp;
        }
        let raw = src.as_slice();
        let seq = self.ctx.seq();
        self.line = raw.to_vec();
        let mut commands = Self::summary(&report.script);
        if report.error.as_ref().is_some_and(Self::not_read) {
            commands.extend(unrun::parsed(raw.get(report.rest..).unwrap_or_default()));
        }
        let summary = ParsedLine::Shell {
            commands,
            error: report.error.as_ref().map(ToString::to_string),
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
            let typed = String::from_utf8_lossy(raw);
            let joins = self
                .d
                .option("history", "join_lines")
                .and_then(serde_json::Value::as_bool)
                == Some(true);
            self.history.push_back(if joins {
                super::introspect::history_line(&typed)
            } else {
                typed.into_owned()
            });
        }
        self.budget = self.ctx.limits.max_script_commands;
        self.budget_reported = false;
        self.fetches = 0;
        self.interrupted = false;
        self.abandoned = false;
        self.flow = Flow::None;
        self.line_delay = 0;
        self.expand_failed = false;
        self.killed = None;
        self.proc_subs.clear();
        self.escaped.clear();
        self.output_cut = false;
        self.alias_view = (!src.contains(&b'\n')).then(|| Arc::clone(&self.aliases));
        self.ctx.meter.begin_line();
        if let Some(a) = &mut self.allowance {
            a.release();
        }
        self.ctx.meter.work(raw.len() as u64);
        let shell = self.d.dialect.shell_name.clone();
        for d in &report.heredoc_eof {
            let mut x = BTreeMap::new();
            x.insert("delimiter", Value::from(d.clone()));
            if let Some(t) = self.text(&shell, "heredoc_eof", x) {
                self.emit_err(&mut resp, &octets::encode(&t));
            }
        }
        if let Some(o) = self.run_parsed(&report, raw, &mut resp, io).await {
            self.status = o.status;
            self.emit_out(&mut resp, &o.stdout);
            self.emit_err(&mut resp, &o.stderr);
            if let Some(s) = o.source {
                resp.degrade_to(s);
            }
        }
        if self.interrupted {
            self.status = self.interrupt_status();
            if let Some(command) = self.traps.get("INT").cloned()
                && !command.is_empty()
            {
                self.interrupted = false;
                self.run_trap(&command, &mut resp, io).await;
            }
        }
        if let Some(status) = self.killed.take() {
            self.status = status;
        }
        // A loop stops at the command budget without asking for another command: the
        // event is due all the same.
        if self.budget == 0 {
            self.report_command_budget();
        }
        // A shell that ran out of its budgets is like a killed one: no traps run.
        if let Some(what) = self.ctx.meter.exhausted() {
            self.end_exhausted(what, &mut resp);
        } else if self.budget == 0 {
            self.say_exhausted(&mut resp);
        } else if self.logout || !self.interactive {
            self.run_exit_trap(&mut resp, io).await;
        }
        self.flow = Flow::None;
        self.flush_escaped(&mut resp);
        self.report_jobs(&mut resp).await;
        self.ctx.flush_honeytokens();
        if resp.truncated() || self.output_cut {
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "output_truncated".to_owned(),
                detail: format!("{} bytes", self.ctx.limits.max_output_bytes),
            });
        }
        resp.exit_status = self.status;
        resp.logout = self.logout;
        resp
    }

    /// Ends a line that used up a budget: the dialect's status and text for an exhausted
    /// shell and one anomaly. The session goes on unless its own total is spent.
    fn end_exhausted(&mut self, what: Exhausted, resp: &mut Response) {
        let cost = self.ctx.meter.line_cost();
        self.ctx.emit(ShellEvent::Anomaly {
            kind: what.name().to_owned(),
            detail: format!("work {}, bytes {}", cost.work, cost.memory),
        });
        self.say_exhausted(resp);
        if what == Exhausted::Session {
            self.logout = true;
        }
    }

    /// The status and text of a line that used up a budget.
    fn say_exhausted(&mut self, resp: &mut Response) {
        let shell = self.d.dialect.shell_name.clone();
        self.status = self.d.status(&shell, "exhausted").unwrap_or(137);
        if let Some(t) = self.render_text(&shell, "exhausted", BTreeMap::new()) {
            let max = self.ctx.limits.max_output_bytes;
            resp.push(Stream::Stderr, &octets::encode(&t), 0, max);
        }
        self.flow = Flow::None;
        self.expand_failed = false;
    }

    /// Positional parameters within the same bound as variables; what does not fit is
    /// dropped, with an anomaly.
    pub(super) fn bounded_args(&self, mut args: Vec<String>) -> Vec<String> {
        let mut left = self.ctx.limits.max_variable_memory;
        let keep = args
            .iter()
            .take_while(|a| match left.checked_sub(a.len() + ENTRY_COST) {
                Some(rest) => {
                    left = rest;
                    true
                }
                None => false,
            })
            .count();
        if keep < args.len() {
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "variable_limit".to_owned(),
                detail: "positional parameters".to_owned(),
            });
            args.truncate(keep);
        }
        args
    }

    pub(super) fn interrupt_status(&self) -> i32 {
        let shell = &self.d.dialect.shell_name;
        self.d.status(shell, "interrupted").unwrap_or(130)
    }

    /// Whether the shell gave up on text it might have run elsewhere (as opposed to text
    /// no shell accepts).
    fn not_read(e: &ParseError) -> bool {
        matches!(e, ParseError::Unsupported(_) | ParseError::TooComplex)
    }

    /// Runs what was read of a script, then answers for the rest: a shell runs each command
    /// before it meets an error further on. `None` when there was none, or when the
    /// commands before it ended the script.
    pub(super) async fn run_parsed(
        &mut self,
        program: &Program,
        src: &[u8],
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Option<Outcome> {
        self.run_script(&program.script, out, io).await;
        let error = program.error.as_ref()?;
        if Self::not_read(error) {
            self.report_unrun(src.get(program.rest..).unwrap_or_default());
        }
        if self.stopped() {
            return None;
        }
        let at = program.rest.min(src.len());
        let line = src
            .get(..at)
            .unwrap_or_default()
            .iter()
            .filter(|c| **c == b'\n')
            .count()
            + 1;
        let text = src.get(at..).unwrap_or_default();
        let text = text.split(|c| *c == b'\n').next().unwrap_or_default();
        // The end of the text is on the line after its last.
        let end = src
            .strip_suffix(b"\n")
            .unwrap_or(src)
            .iter()
            .filter(|c| **c == b'\n')
            .count()
            + 2;
        Some(
            self.parse_error_at(error, Some((line, end, octets::decode(text))))
                .await,
        )
    }

    /// Reports the downloads written in text that was not run.
    pub(super) fn report_unrun(&mut self, src: &[u8]) {
        for d in unrun::downloads(src) {
            self.ctx.emit(ShellEvent::DownloadAttempt {
                tool: d.tool,
                argv: d.argv,
                url: d.url,
                outcome: "unsupported".to_owned(),
                status: None,
                bytes: None,
                sha256: None,
                saved_as: None,
            });
        }
    }

    pub(super) async fn parse_error(&mut self, e: &ParseError) -> Outcome {
        self.parse_error_at(e, None).await
    }

    /// [`Self::parse_error`] knowing where it is: the number and text of the failing line,
    /// and the number of the line the text ends on.
    async fn parse_error_at(
        &mut self,
        e: &ParseError,
        place: Option<(usize, usize, String)>,
    ) -> Outcome {
        let shell = self.d.dialect.shell_name.clone();
        let mut o = Outcome::default();
        let (key, reason) = match e {
            ParseError::Unexpected(tok) => {
                let mut x = BTreeMap::new();
                x.insert("token", Value::from(tok.clone()));
                if let Some((line, _, text)) = &place {
                    x.insert("line", Value::from(*line as u64));
                    x.insert("source_line", Value::from(text.clone()));
                }
                // A here-string where there are none is told apart.
                let key =
                    if tok == "<<<" && self.d.text(&shell, "syntax_error_redirection").is_some() {
                        "syntax_error_redirection"
                    } else {
                        "syntax_error"
                    };
                self.fail(&mut o, &shell, key, x, 2);
                ("syntax_error", None)
            }
            ParseError::Unterminated(what) => {
                let mut x = BTreeMap::new();
                x.insert("what", Value::from(*what));
                // Shells differ in the line they name: where the quote was opened, or
                // where the text ended.
                if let Some((line, end, _)) = &place {
                    x.insert("line", Value::from(*line as u64));
                    x.insert("end_line", Value::from(*end as u64));
                }
                self.fail(&mut o, &shell, "unterminated", x, 2);
                ("unterminated", None)
            }
            ParseError::UnexpectedEof { expecting } => {
                let mut x = BTreeMap::new();
                x.insert("expecting", Value::from(expecting.clone()));
                if let Some((_, end, _)) = &place {
                    x.insert("line", Value::from(*end as u64));
                }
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
        self.logout
            || self.budget == 0
            || self.interrupted
            || self.abandoned
            || self.flow != Flow::None
            || self.exhausted()
    }

    /// Whether the line has used up its work or memory (see [`crate::meter`]).
    pub(super) fn exhausted(&self) -> bool {
        self.ctx.meter.exhausted().is_some()
    }

    /// Takes one unit of the line's command budget; false (and one anomaly) when spent.
    pub(super) fn spend(&mut self) -> bool {
        if !self.ctx.meter.work(256) {
            return false;
        }
        if self.budget == 0 {
            self.report_command_budget();
            return false;
        }
        self.budget -= 1;
        true
    }

    /// One anomaly per line for a spent command budget.
    fn report_command_budget(&mut self) {
        if !self.budget_reported {
            self.budget_reported = true;
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "command_budget".into(),
                detail: format!("{} commands", self.ctx.limits.max_script_commands),
            });
        }
    }

    /// Takes one download from the line's allowance; without one left the line (or the
    /// background job) ends, with one anomaly.
    pub(super) fn may_fetch(&mut self) -> bool {
        let max = self.ctx.limits.max_fetches_per_line;
        if self.fetches >= max {
            self.budget = 0;
            if !self.budget_reported {
                self.budget_reported = true;
                self.ctx.emit(ShellEvent::Anomaly {
                    kind: "fetch_budget".into(),
                    detail: format!("{max} downloads"),
                });
            }
            return false;
        }
        self.fetches += 1;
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
        let live = self.interactive || self.stdin.kind != StdinKind::Closed;
        if self.capture > 0 || self.bg_depth > 0 || !live {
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
                // `trap '' INT` ignores the key.
                if self.traps.get("INT").is_some_and(String::is_empty) {
                    return false;
                }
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
        if p.negate {
            self.cond_depth += 1;
        }
        // A compound command alone leaves the statuses of the pipelines inside it.
        let statuses = self
            .d
            .dialect
            .computed
            .pipeline_status
            .clone()
            .filter(|_| n > 1 || p.cmds.iter().all(|c| c.compound.is_none()));
        let mut each = Vec::new();
        for (i, cmd) in p.cmds.iter().enumerate() {
            let last = i + 1 == n;
            let to_tty = last && self.tty && self.capture == 0;
            // Every element of a pipeline is a subshell of its own.
            let scope = (n > 1).then(|| self.enter_subshell());
            let outer = std::mem::replace(&mut self.last_element, last);
            let (stdout, st) = self
                .run_command(cmd, stdin.take(), last, to_tty, out, io)
                .await;
            self.last_element = outer;
            if let Some(scope) = scope {
                Box::pin(self.leave_subshell(scope, out, io)).await;
                self.status = st;
            }
            status = st;
            if st != 0 {
                failed = st;
            }
            if statuses.is_some() && each.len() < self.ctx.limits.max_array_elements {
                each.push(st);
            }
            if last {
                self.emit_out(out, &stdout);
            } else {
                stdin = Some(stdout);
            }
            if self.logout || self.interrupted || self.exhausted() {
                break;
            }
        }
        if p.negate {
            self.cond_depth -= 1;
        }
        if let Some(name) = statuses
            && self
                .vars
                .clear_array(&name, false, &self.ctx.limits)
                .is_ok()
        {
            for (i, st) in each.iter().enumerate() {
                self.set_element(&name, &Key::Index(i as u64), &st.to_string());
            }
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
        } else if self.cond_depth == 0
            && !self.exhausted()
            && !p.negate
            && self.status != 0
            && self.flow == Flow::None
            && !self.logout
        {
            if let Some(command) = self.traps.get("ERR").cloned() {
                Box::pin(self.run_trap(&command, out, io)).await;
            }
            if self.opts.errexit {
                self.logout = true;
            }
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
            let r = match &cmd.compound {
                Some(c) => self.run_compound_cmd(cmd, c, stdin, last, out, io).await,
                None => self.run_simple(cmd, stdin, to_tty, last, out, io).await,
            };
            // What a compound command (an arithmetic assignment, say) ran into.
            let shell = self.d.dialect.shell_name.clone();
            match Box::pin(self.refused(Some(&shell), out)).await {
                Some(status) => (r.0, status),
                None => r,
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
            fds: FdChanges::new(),
            stdin_fd: None,
        };
        // Files of descriptors that are open already: not created a second time.
        let mut held: Vec<usize> = Vec::new();
        // The file standard input was last read from.
        let mut input_from = None;
        for rd in redirs {
            match rd.op {
                RedirOp::HereDoc { .. } => {
                    let data = match &rd.body {
                        Some(w) => self.expand_data(w, out, io).await,
                        None => Vec::new(),
                    };
                    if rd.fd == 0 {
                        r.stdin = Some(data);
                        r.stdin_fd = None;
                    } else if rd.fd > 2 {
                        r.fds.push((rd.fd, Some(Fd::Input(Arc::new(data), 0))));
                    }
                    continue;
                }
                RedirOp::HereString => {
                    let mut data = match &rd.target {
                        Some(w) => self.expand_data(w, out, io).await,
                        None => Vec::new(),
                    };
                    data.push(b'\n');
                    if rd.fd == 0 {
                        r.stdin = Some(data);
                        r.stdin_fd = None;
                    } else if rd.fd > 2 {
                        r.fds.push((rd.fd, Some(Fd::Input(Arc::new(data), 0))));
                    }
                    continue;
                }
                RedirOp::Close => {
                    match rd.fd {
                        0 => r.stdin = Some(Vec::new()),
                        1 => r.d1 = Dest::Null,
                        2 => r.d2 = Dest::Null,
                        n => r.fds.push((n, None)),
                    }
                    continue;
                }
                RedirOp::DupIn(m) => {
                    if m < 3 {
                        continue;
                    }
                    match self.descriptor(&r.fds, m).cloned() {
                        Some(fd) if rd.fd > 2 => r.fds.push((rd.fd, Some(fd))),
                        Some(Fd::Input(..)) if rd.fd == 0 => {
                            // A descriptor this very command opens is applied before it
                            // is read.
                            r.stdin = None;
                            r.stdin_fd = Some(m);
                        }
                        Some(Fd::File(path)) if rd.fd == 0 => {
                            r.stdin = Some(self.read_file(&path).unwrap_or_default());
                            r.stdin_fd = None;
                        }
                        Some(_) => {}
                        None => return Err(self.bad_descriptor(m)),
                    }
                    continue;
                }
                _ => {}
            }
            let target = match &rd.target {
                Some(w) => {
                    let fields = self.expand_word(w, true, true, out, io).await;
                    match fields.as_slice() {
                        [one] => Some(octets::decode(one)),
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
                    // What is written back into the input is not seen again here.
                    s if is_stdin_path(s) => Dest::Null,
                    "/dev/stdout" => Dest::Stdout,
                    "/dev/stderr" => Dest::Stderr,
                    _ => {
                        files.push((s.to_owned(), append));
                        Dest::File(files.len() - 1)
                    }
                }
            };
            match (rd.op, target) {
                // `< /dev/stdin` leaves the input where it is.
                (RedirOp::In, Some(t)) if rd.fd == 0 && is_stdin_path(&t) => {}
                (RedirOp::In, Some(t)) => match self.read_file(&t) {
                    Ok(data) if rd.fd > 2 => {
                        r.fds.push((rd.fd, Some(Fd::Input(Arc::new(data), 0))));
                    }
                    Ok(data) => {
                        r.stdin = Some(data);
                        r.stdin_fd = None;
                        input_from = self.path(&t).ok().map(|p| p.to_string());
                    }
                    Err(e) => {
                        let mut o = Outcome::default();
                        // Some shells word a failure to read apart from one to write.
                        let own = format!("redirect_in.{}", e.key());
                        let cmd = if self.d.dialect.texts.contains_key(&own) {
                            "redirect_in"
                        } else {
                            "redirect"
                        };
                        self.fail_path(&mut o, cmd, e.key(), &t, 1);
                        return Err(o);
                    }
                },
                (RedirOp::ReadWrite, Some(t)) if rd.fd > 2 => {
                    let d = dest_for(&t, &mut r.files, true);
                    let fd = self.descriptor_of(d, &r.files);
                    r.fds.push((rd.fd, Some(fd)));
                }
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
                    } else if rd.fd > 2 {
                        let fd = self.descriptor_of(d, &r.files);
                        r.fds.push((rd.fd, Some(fd)));
                    }
                }
                (RedirOp::Both | RedirOp::BothAppend, Some(t)) => {
                    let d = dest_for(&t, &mut r.files, rd.op == RedirOp::BothAppend);
                    r.d1 = d;
                    r.d2 = d;
                }
                (RedirOp::Dup(m), _) => {
                    let src = match m {
                        0 => Dest::Null,
                        1 => r.d1,
                        2 => r.d2,
                        _ => match self.descriptor(&r.fds, m).cloned() {
                            Some(Fd::Stream(d)) => d,
                            Some(Fd::File(path)) => {
                                held.push(r.files.len());
                                r.files.push((path, true));
                                Dest::File(r.files.len() - 1)
                            }
                            Some(Fd::Input(..)) | None => return Err(self.bad_descriptor(m)),
                        },
                    };
                    if rd.fd == 2 {
                        r.d2 = src;
                    } else if rd.fd == 1 {
                        r.d1 = src;
                    } else if rd.fd > 2 {
                        let fd = self.descriptor_of(src, &r.files);
                        r.fds.push((rd.fd, Some(fd)));
                    }
                }
                _ => {}
            }
        }
        // Open (create or truncate) output files before running, as a shell does.
        for (i, (path, append)) in r.files.clone().into_iter().enumerate() {
            if held.contains(&i) {
                continue;
            }
            if let Err(e) = self.write_file(&path, b"", append, WriteCause::Redirect) {
                let mut o = Outcome::default();
                self.fail_path(&mut o, "redirect", e.key(), &path, 1);
                return Err(o);
            }
        }
        // `cmd < f > f`: the file is emptied before the command reads it.
        if let Some(read) = input_from
            && r.files.iter().any(|(path, append)| {
                !append && self.path(path).is_ok_and(|p| p.to_string() == read)
            })
        {
            r.stdin = r.stdin.map(|_| Vec::new());
        }
        Ok(r)
    }

    /// What a descriptor duplicated from `d` holds. A file's path is fixed now: a later
    /// `cd` does not move it.
    fn descriptor_of(&self, d: Dest, files: &[(String, bool)]) -> Fd {
        match d {
            Dest::File(i) => match files.get(i) {
                Some((path, _)) => Fd::File(
                    self.path(path)
                        .map_or_else(|_| path.clone(), |p| p.to_string()),
                ),
                None => Fd::Stream(Dest::Null),
            },
            other => Fd::Stream(other),
        }
    }

    /// The failed command of a redirection to a descriptor that is not open.
    fn bad_descriptor(&self, n: u8) -> Outcome {
        let mut o = Outcome::default();
        let mut x = BTreeMap::new();
        x.insert("fd", Value::from(n));
        let shell = self.d.dialect.shell_name.clone();
        self.fail(&mut o, &shell, "bad_descriptor", x, 1);
        o
    }

    /// Sends a command's output where its routing says; returns what goes down the pipe.
    pub(super) fn route(
        &mut self,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        r: &Routing,
        out: &mut Response,
    ) -> (Vec<u8>, bool) {
        let mut pipe_out = Vec::new();
        // A file that could not be written fails the command that wrote it.
        let mut failed = false;
        for (data, dest) in [(stdout, r.d1), (stderr, r.d2)] {
            if data.is_empty() {
                continue;
            }
            match dest {
                Dest::Stdout => pipe_out.extend_from_slice(&data),
                Dest::Stderr => self.emit_err(out, &data),
                Dest::Direct(s) => self.emit_direct(out, s, &data),
                Dest::Null => {}
                Dest::File(i) => {
                    if let Some((path, _)) = r.files.get(i).cloned()
                        && let Err(e) = self.write_redirected(&path, &data)
                    {
                        failed = true;
                        let mut eo = Outcome::default();
                        let writer = self.writer.clone();
                        // A command says itself that the disk is full, where the dialect
                        // has its text; the shell's own complaint is about opening.
                        if e == FsError::NoSpace && self.d.text(&writer, "write_error").is_some() {
                            self.fail(&mut eo, &writer, "write_error", BTreeMap::new(), 1);
                        } else {
                            self.fail_path(&mut eo, "redirect", e.key(), &path, 1);
                        }
                        self.emit_err(out, &eo.stderr);
                    }
                }
            }
        }
        (pipe_out, failed)
    }

    /// Appends what a redirection took. What does not fit within `max_file_bytes` is left
    /// out and the write fails as on a full disk: the file is not reported as whole.
    pub(super) fn write_redirected(&mut self, path: &str, data: &[u8]) -> Result<(), FsError> {
        let size = self
            .path(path)
            .ok()
            .and_then(|p| self.fs.stat(&p).ok())
            .map_or(0, |m| usize::try_from(m.size).unwrap_or(usize::MAX));
        let room = self.ctx.limits.max_file_bytes.saturating_sub(size);
        let part = data.get(..room).unwrap_or(data);
        self.write_file(path, part, true, WriteCause::Redirect)?;
        if part.len() < data.len() {
            return Err(FsError::NoSpace);
        }
        Ok(())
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
        if !self.spend() {
            return (Vec::new(), 1);
        }
        self.ctx.meter.give_turn().await;
        let mark = self.proc_subs.len();
        // Boxed: this is on the path of every recursion, and stack is scarce.
        let r = Box::pin(self.simple_command(cmd, stdin, to_tty, last, out, io)).await;
        Box::pin(self.close_proc_subs(mark, out, io)).await;
        r
    }

    /// Expands and runs one simple command: words, redirections, assignments, the command.
    async fn simple_command(
        &mut self,
        cmd: &SimpleCmd,
        stdin: Option<Vec<u8>>,
        to_tty: bool,
        last: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> (Vec<u8>, i32) {
        self.subst_status = None;
        let at_line = cmd.line.max(1);
        self.at_line = at_line;
        let words = self.expand_aliases(&cmd.words);
        let argv = self.expand_words(&words, out, io).await;
        // A substitution ran commands of its own.
        self.at_line = at_line;
        if self.expand_failed {
            self.expand_failed = false;
            return (Vec::new(), self.status);
        }
        if self.stopped() {
            return (Vec::new(), self.status);
        }
        let name = argv.first().map(|a| octets::decode(a));
        // `declare -a x=(…)`: the array belongs to the command, not to its environment.
        let declaring = matches!(
            name.as_deref(),
            Some("declare" | "typeset" | "local" | "export" | "readonly")
        );
        let (late, prefix): (Vec<&Assign>, Vec<&Assign>) = cmd.assigns.iter().partition(|a| {
            declaring
                && matches!(a.value, AssignValue::Array(_))
                && argv.iter().skip(1).any(|w| w == a.name.as_bytes())
        });
        let routing = match Box::pin(self.redirections(&cmd.redirs, stdin, out, io)).await {
            Ok(r) => r,
            Err(o) => return Box::pin(self.finish_error(o, &argv, out)).await,
        };
        // A redirection's own expansions may have spent the line.
        if self.exhausted() {
            return (Vec::new(), self.status);
        }
        let Some(name) = name else {
            // Assignments alone stay in the shell; each one sees those before it.
            let mut traced = Vec::new();
            for a in prefix {
                self.assign(a, out, io).await;
                if self.expand_failed {
                    self.expand_failed = false;
                    return (Vec::new(), self.status);
                }
                if let Some(status) = Box::pin(self.refused(None, out)).await {
                    return (Vec::new(), status);
                }
                traced.push(self.traced(a));
            }
            if self.opts.xtrace && !traced.is_empty() {
                self.xtrace(&traced, &[], out);
            }
            self.status = self.subst_status.unwrap_or(0);
            return (Vec::new(), self.status);
        };
        let saved = self.assign_temporary(&prefix, out, io).await;
        if self.expand_failed {
            self.expand_failed = false;
            self.restore_variables(saved);
            return (Vec::new(), self.status);
        }
        // `r=2 command` with `r` read-only: reported, and the command still runs unless the
        // shell ends over it.
        let shell = self.d.dialect.shell_name.clone();
        if Box::pin(self.refused(Some(&shell), out)).await.is_some() && self.logout {
            self.restore_variables(saved);
            return (Vec::new(), self.status);
        }
        if self.opts.xtrace {
            let traced: Vec<String> = prefix.iter().map(|a| self.traced(a)).collect();
            self.xtrace(&traced, &argv, out);
        }
        let r = if let Some(body) = self.funcs.get(&name).cloned() {
            Box::pin(self.call_function(body, &argv, routing, last, out, io)).await
        } else if self.is_exec(&name) {
            Box::pin(self.b_exec(argv, routing, to_tty, out, io)).await
        } else {
            self.direct = last && routing.d1 == Dest::Stdout && routing.d2 == Dest::Stderr;
            Box::pin(self.run_argv(argv, routing, to_tty, out, io)).await
        };
        self.restore_variables(saved);
        for a in late {
            self.assign(a, out, io).await;
            self.expand_failed = false;
        }
        match Box::pin(self.refused(Some(&name), out)).await {
            Some(status) => (r.0, status),
            None => r,
        }
    }

    /// Runs a command that is not a function, and routes what it wrote.
    async fn run_argv(
        &mut self,
        argv: Vec<Vec<u8>>,
        routing: Routing,
        to_tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> (Vec<u8>, i32) {
        let mut routing = routing;
        let on_terminal = |d: Dest| matches!(d, Dest::Stdout | Dest::Direct(Stream::Stdout));
        let tty_out = to_tty
            && on_terminal(routing.d1)
            && self.redirect.as_ref().is_none_or(|r| on_terminal(r.d1));
        // Descriptors the command opens are open while it runs (`sh script 3>log`).
        let saved = self.apply_fds(std::mem::take(&mut routing.fds), routing.d1, routing.d2);
        let depth = self.stdin_stack.len();
        let reading = routing.stdin_fd.filter(|n| self.push_fd_input(*n));
        self.stdout_through = self.last_element
            && self.capture == 0
            && self.bg_depth == 0
            && self.redirect.is_none()
            && routing.d1 == Dest::Stdout
            && routing.d2 == Dest::Stderr;
        let gathered = std::mem::replace(&mut self.gathered, !self.stdout_through);
        let mut o = self
            .dispatch(argv.clone(), routing.stdin.clone(), tty_out, out, io)
            .await;
        self.gathered = gathered;
        self.writer = argv.first().map(|a| octets::decode(a)).unwrap_or_default();
        if let Some(n) = reading {
            self.pop_fd_input(n, depth);
        }
        self.restore_fds(saved);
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
        // What a command wrote counts against the line like everything else it built.
        if !self
            .ctx
            .meter
            .build(o.stdout.len().saturating_add(o.stderr.len()))
        {
            return (Vec::new(), self.status);
        }
        let delay = self.take_delay(o.delay_ms);
        if delay > 0 {
            out.push(Stream::Stdout, b"", delay, self.ctx.limits.max_output_bytes);
            if self.flush_out(out, io).await {
                return (Vec::new(), self.status);
            }
        }
        let (pipe_out, failed) = self.route(
            std::mem::take(&mut o.stdout),
            std::mem::take(&mut o.stderr),
            &routing,
            out,
        );
        self.status = if failed && o.status == 0 { 1 } else { o.status };
        (pipe_out, self.status)
    }

    fn is_exec(&self, name: &str) -> bool {
        matches!(
            self.d.dialect.commands.get(name),
            Some(CommandSpec::Builtin { implementation })
                if implementation.as_deref().unwrap_or(name) == "exec"
        )
    }

    /// `exec`: redirections that stay, or a command that takes the shell's place.
    async fn b_exec(
        &mut self,
        mut argv: Vec<Vec<u8>>,
        routing: Routing,
        to_tty: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> (Vec<u8>, i32) {
        argv.remove(0);
        if argv.first().is_some_and(|a| a == b"--") {
            argv.remove(0);
        }
        if argv.is_empty() {
            if let Some(data) = routing.stdin.clone()
                && self.stdin_stack.len() < 16
            {
                self.stdin_stack.push((Arc::new(data), 0));
            }
            self.redirect_shell(routing);
            self.status = 0;
            return (Vec::new(), 0);
        }
        // A shell that becomes another shell simply goes on.
        if let [one] = argv.as_slice()
            && !self.input_open()
        {
            let one = String::from_utf8_lossy(one);
            let base = one.rsplit('/').next().unwrap_or_default();
            if self.d.dialect.exec.shells.iter().any(|s| s == base) {
                self.status = 0;
                return (Vec::new(), 0);
            }
        }
        self.direct = false;
        // `exec` runs programs: a word that only the shell itself knows is none, unless a
        // program of that name is in `PATH`.
        let internal = argv
            .first()
            .map(|a| octets::decode(a))
            .filter(|n| SHELL_WORDS.contains(&n.as_str()) && self.find_in_path(n).is_none());
        let (stdout, status) = match internal {
            Some(name) => self.exec_not_found(&name, &routing, out),
            None => self.run_argv(argv, routing, to_tty, out, io).await,
        };
        if !(self.interactive && matches!(status, 126 | 127)) {
            // The shell is replaced: its `EXIT` trap never runs.
            self.traps.shift_remove("EXIT");
            self.logout = true;
        }
        (stdout, status)
    }

    /// `exec` of a word that is no program: the text `exec.not_found` of the dialect, or
    /// that of an unknown command.
    fn exec_not_found(
        &mut self,
        name: &str,
        routing: &Routing,
        out: &mut Response,
    ) -> (Vec<u8>, i32) {
        let mut o = Outcome::default();
        let x = BTreeMap::from([("name", Value::from(name.to_owned()))]);
        if self.text("exec", "not_found", x.clone()).is_some() {
            self.fail(&mut o, "exec", "not_found", x, 127);
        } else {
            let shell = self.d.dialect.shell_name.clone();
            self.fail(&mut o, &shell, "command_not_found", x, 127);
        }
        let (stdout, _) = self.route(o.stdout, o.stderr, routing, out);
        self.status = o.status;
        (stdout, o.status)
    }

    /// An assignment as `set -x` shows it.
    fn traced(&self, a: &Assign) -> String {
        match (&a.value, &a.index, self.vars.get(&a.name)) {
            (AssignValue::Word(_), None, Some(v)) => format!("{}={v}", a.name),
            _ => a.display(),
        }
    }

    /// `set -x` trace line.
    /// Whether `set -x` also shows the heads of `for` and `case` and arithmetic commands.
    pub(super) fn compound_trace(&self) -> bool {
        self.opts.xtrace && self.option_bool("xtrace", "compound")
    }

    fn option_bool(&self, cmd: &str, key: &str) -> bool {
        self.d.option(cmd, key).and_then(serde_json::Value::as_bool) == Some(true)
    }

    pub(super) fn xtrace(&mut self, assigns: &[String], argv: &[Vec<u8>], out: &mut Response) {
        let prefix = match self.vars.get("PS4") {
            Some(p) => p.to_owned(),
            None => {
                let shell = self.d.dialect.shell_name.clone();
                match self.text(&shell, "xtrace_prefix", BTreeMap::new()) {
                    Some(t) => t,
                    None => return,
                }
            }
        };
        let mut line = octets::encode(&prefix).into_owned();
        // bash says how deep it is by repeating the first character of the prefix.
        if self.option_bool("xtrace", "nesting")
            && let Some(first) = line.first().copied()
        {
            for _ in 0..self.trace_depth.min(32) {
                line.insert(0, first);
            }
        }
        // Where the shell quotes what it traces (option `xtrace.quote`). A compound's head
        // comes as one word, already as it is shown.
        let quote = self.option_bool("xtrace", "quote")
            && !(assigns.is_empty()
                && argv.len() == 1
                && argv.first().is_some_and(|w| {
                    [&b"for "[..], b"case ", b"(( "]
                        .iter()
                        .any(|head| w.starts_with(head))
                }));
        let assigns = assigns.iter().map(|a| match a.split_once('=') {
            Some((name, value)) if quote && !value.is_empty() => octets::encode(&format!(
                "{name}={}",
                super::interp::traced_word(&octets::encode(value))
            ))
            .into_owned(),
            _ => octets::encode(a).into_owned(),
        });
        let argv = argv.iter().map(|w| {
            if quote {
                octets::encode(&super::interp::traced_word(w)).into_owned()
            } else {
                w.clone()
            }
        });
        for (i, w) in assigns.chain(argv).enumerate() {
            if i > 0 {
                line.push(b' ');
            }
            if !self.ctx.meter.build(w.len()) {
                break;
            }
            line.extend_from_slice(&w);
        }
        line.push(b'\n');
        self.emit_err(out, &line);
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
        self.emit_err(out, &o.stderr);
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
            "0" => Some(
                self.arg0
                    .clone()
                    .unwrap_or_else(|| self.d.dialect.shell_name.clone()),
            ),
            "@" | "*" => Some(self.positional.join(" ")),
            "!" => self.last_bg_pid.map(|p| p.to_string()),
            n if self.d.dialect.computed.random.as_deref() == Some(n) => {
                let r = u32::from_le_bytes(rsh_base::random_array(self.ctx.env.as_ref()));
                let max = self.d.dialect.computed.random_max;
                Some((u64::from(r) % (u64::from(max) + 1)).to_string())
            }
            "-" => Some(self.flags_string()),
            n if self.d.dialect.computed.line_number.as_deref() == Some(n) => {
                Some(self.line_number().to_string())
            }
            n if self.d.dialect.computed.seconds.as_deref() == Some(n) => {
                Some((self.now_ms().saturating_sub(self.started_ms) / 1000).to_string())
            }
            n if self.d.dialect.computed.process_id.as_deref() == Some(n) => {
                Some(self.pid.saturating_add(self.subshell_level).to_string())
            }
            n if n.as_bytes().first().is_some_and(u8::is_ascii_digit) => n
                .parse::<usize>()
                .ok()
                .and_then(|i| self.positional.get(i.wrapping_sub(1)))
                .cloned(),
            n => self.vars.get(n).map(str::to_owned),
        }
    }

    /// `$-`.
    pub(super) fn flags_string(&self) -> String {
        // The options a shell has on by itself differ with the way it was started
        // (option `shell.flags`); `set` adds to them.
        let flags = self.d.option("shell", "flags");
        let started = if self.interactive {
            "interactive"
        } else if self.piped {
            "stdin"
        } else if self.in_script {
            "script"
        } else {
            "command"
        };
        let base = flags.and_then(|f| f.get(started)).and_then(Json::as_str);
        let mut s = base.unwrap_or_default().to_owned();
        for (on, c) in [
            (self.opts.errexit, 'e'),
            (self.opts.noglob, 'f'),
            (self.tty && base.is_none(), 'i'),
            (self.opts.nounset, 'u'),
            (self.opts.xtrace, 'x'),
        ] {
            if on && !s.contains(c) {
                s.push(c);
            }
        }
        if let Some(order) = flags.and_then(|f| f.get("order")).and_then(Json::as_str) {
            let mut chars: Vec<char> = s.chars().collect();
            chars.sort_by_key(|c| order.find(*c).unwrap_or(order.len()));
            s = chars.into_iter().collect();
        }
        s
    }

    /// The number of the line being run: of the input in an interactive shell, of the
    /// script or command text otherwise.
    pub(super) fn line_number(&self) -> u64 {
        if self.interactive {
            self.input_lines.max(1)
        } else {
            u64::from(self.at_line.max(1))
        }
    }

    pub(super) fn home_of(&self, user: &str) -> Option<String> {
        if user.is_empty() {
            return Some(self.vars.get("HOME").unwrap_or(&self.user.home).to_owned());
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
            let mut v = self.capture_output(src, out, io).await;
            // Every shell drops NUL bytes from what a substitution reads.
            v.retain(|b| *b != 0);
            while v.last() == Some(&b'\n') {
                v.pop();
            }
            v
        })
    }

    /// Runs `src` in a subshell and returns what it writes to standard output. `$?` of the
    /// running command does not change; the subshell's status goes to `subst_status`.
    pub(super) fn capture_output<'a>(
        &'a mut self,
        src: &'a [u8],
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            if self.depth >= self.ctx.limits.max_nesting {
                let o = self.nesting_refused("command substitution");
                self.emit_err(out, &o.stderr);
                return Vec::new();
            }
            if !self.ctx.meter.work(64 + src.len() as u64) {
                return Vec::new();
            }
            let script = match syntax::parse_with(src, self.parse_limits(), &self.parse_options()) {
                Ok(s) => s,
                Err(e) => {
                    let o = self.parse_error(&e).await;
                    self.emit_err(out, &o.stderr);
                    return Vec::new();
                }
            };
            let mut sub = Response::default();
            let status = self.status;
            let scope = self.enter_subshell();
            self.redirect = None;
            if !self
                .d
                .option("set", "errexit_in_substitution")
                .and_then(Json::as_bool)
                .unwrap_or(true)
            {
                self.opts.errexit = false;
            }
            self.depth += 1;
            self.capture += 1;
            self.trace_depth += 1;
            self.run_script(&script, &mut sub, io).await;
            self.leave_subshell(scope, &mut sub, io).await;
            self.trace_depth -= 1;
            self.capture -= 1;
            self.note_cut(&sub);
            self.flush_escaped(out);
            self.depth -= 1;
            self.subst_status = Some(self.status);
            // bash shows the substitution's status to the rest of the same command.
            if !self
                .d
                .option("set", "substitution_sets_status")
                .and_then(Json::as_bool)
                .unwrap_or(false)
            {
                self.status = status;
            }
            out.degrade_to(sub.source);
            let delay = sub.total_delay_ms();
            if delay > 0 {
                out.push(Stream::Stdout, b"", delay, self.ctx.limits.max_output_bytes);
            }
            let err = sub.stderr();
            self.emit_err(out, &err);
            sub.stdout()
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
                        if !self.ctx.meter.work(8) {
                            return Vec::new();
                        }
                        let name = e.name.as_bytes();
                        if name.first() == Some(&b'.') && c.first() != Some(&b'.') {
                            continue;
                        }
                        if fnmatch_metered(c, a, name, &self.ctx.meter) {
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
        // `*/` matches directories only and keeps the slash.
        let directories = pat.len() > 1 && pat.last() == Some(&b'/');
        let mut out: Vec<Vec<u8>> = cands
            .into_iter()
            .filter(|(p, _)| {
                if directories {
                    self.fs.stat(p).is_ok_and(|m| m.kind == FileKind::Dir)
                } else {
                    self.fs.lstat(p).is_ok()
                }
            })
            .map(|(_, mut s)| {
                if directories {
                    s.push(b'/');
                }
                s
            })
            .collect();
        out.sort();
        out.truncate(max);
        out
    }

    // -----------------------------------------------------------------------------------
    // Dispatch
    // -----------------------------------------------------------------------------------

    /// Every file `name` names in `PATH`, as `which -a` and `type -a` list them.
    pub(super) fn all_in_path(&self, name: &str) -> Vec<String> {
        let path = self.vars.get("PATH").unwrap_or_default().to_owned();
        let mut found = Vec::new();
        for dir in path.split(':').filter(|d| !d.is_empty()).take(64) {
            if !self
                .ctx
                .meter
                .work(8 + (dir.len() + name.len()) as u64 / 16)
            {
                break;
            }
            let full = format!("{}/{name}", dir.trim_end_matches('/'));
            if let Ok(p) = self.path(&full)
                && let Ok(m) = self.fs.stat(&p)
                && m.kind != FileKind::Dir
                && m.mode & 0o111 != 0
            {
                found.push(full);
            }
        }
        found
    }

    pub(super) fn find_in_path(&self, name: &str) -> Option<String> {
        let path = self.vars.get("PATH").unwrap_or_default().to_owned();
        for dir in path.split(':').filter(|d| !d.is_empty()).take(64) {
            if !self
                .ctx
                .meter
                .work(8 + (dir.len() + name.len()) as u64 / 16)
            {
                return None;
            }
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

    /// Whether `name` is part of the shell itself, so that `PATH` has no say in it.
    fn is_internal(&self, name: &str) -> bool {
        const ALWAYS: &[&str] = &[
            ".", ":", "[", "bg", "break", "cd", "command", "continue", "declare", "echo", "eval",
            "exec", "exit", "export", "false", "fg", "history", "jobs", "kill", "let", "local",
            "printf", "pwd", "read", "readonly", "return", "set", "shift", "source", "test",
            "trap", "true", "type", "typeset", "unset", "wait", "alias", "unalias", "umask",
            "ulimit",
        ];
        ALWAYS.contains(&name)
            || self
                .d
                .option("type", "builtins")
                .and_then(Json::as_array)
                .is_some_and(|a| a.iter().any(|b| b.as_str() == Some(name)))
    }

    /// Whether `PATH` leads to the dialect's program `name`. Where the filesystem holds its
    /// file, the file says where it is; where it holds none, any of the dialect's command
    /// directories will do.
    fn reachable(&self, name: &str) -> bool {
        // A shell that was never given a `PATH` is not asked for one.
        let path = match self.vars.get("PATH") {
            Some(path) => path,
            None if self.has_path => "",
            None => return true,
        };
        self.ctx.meter.work(64 + path.len() as u64 / 8);
        if self.find_in_path(name).is_some() {
            return true;
        }
        let dirs = &self.d.dialect.bin_dirs;
        let placed = dirs.iter().any(|d| {
            self.path(&format!("{}/{name}", d.trim_end_matches('/')))
                .is_ok_and(|p| self.fs.stat(&p).is_ok())
        });
        !placed
            && path.split(':').take(64).any(|entry| {
                let entry = entry.trim_end_matches('/');
                dirs.iter().any(|d| d.trim_end_matches('/') == entry)
            })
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
            // Commands that run a command (`nohup`, `env`, `command`, `busybox`, aliases)
            // come back here, as many deep as the line has words.
            if self.nested_too_deep(out).await {
                return Outcome::status(self.status);
            }
            let name = octets::decode(first);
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
            let known = self.d.dialect.commands.get(&name);
            let program = !matches!(known, Some(CommandSpec::Alias { .. }) | None)
                && !self.is_internal(&name);
            if known.is_some() && (!program || self.reachable(&name)) {
                if program {
                    self.note_hashed(&name);
                }
                return self.run_named(&name, argv, stdin, tty, out, io).await;
            }
            let mut o = Outcome::default();
            let mut x = BTreeMap::new();
            x.insert("name", Value::from(name.clone()));
            // A builtin the shell has and the emulation does not: what it says is not
            // known, and it is certainly not "not found".
            if known.is_none()
                && self.shell_builtins().contains(&name)
                && self.find_in_path(&name).is_none()
            {
                o.missing = Some(MissReason::NotCaptured);
                return o;
            }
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
                // A program of the system that is not emulated. It never passes for
                // one that ran and had nothing to say.
                Some(_) => {
                    // Run with nothing to work on, it may still say what was captured.
                    if argv.len() == 1
                        && let Some(said) = self.bare(&name)
                    {
                        return said;
                    }
                    o.missing = Some(MissReason::NotCaptured);
                    o.status = self.d.status(&name, "not_captured").unwrap_or(1);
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

    pub(super) fn run_named<'a>(
        &'a mut self,
        name: &'a str,
        argv: Vec<Vec<u8>>,
        stdin: Option<Vec<u8>>,
        tty: bool,
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            let Some(spec) = self.d.dialect.commands.get(name).cloned() else {
                return Outcome::status(127);
            };
            let args: Vec<String> = argv.iter().skip(1).map(|a| octets::decode(a)).collect();
            // What `/proc/self/exe` names while this runs: the program, or the shell for
            // what the shell does itself.
            let program = if self.is_internal(name) {
                None
            } else {
                self.find_in_path(name)
                    .and_then(|p| VPath::parse(&p).ok())
                    .and_then(|p| self.fs.canonicalize(&p).ok())
            };
            self.fs.exe = program.unwrap_or_else(|| self.fs.shell_exe.clone());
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
                CommandSpec::Template { .. } if args.is_empty() && self.bare(name).is_some() => {
                    self.bare(name).unwrap_or_default()
                }
                CommandSpec::Template { variants, timing } => {
                    let joined = args.join(" ");
                    let chosen = variants.iter().find(|v| {
                        let exact = v.args.as_ref().is_none_or(|a| *a == args);
                        let re = v.args_regex.as_ref().is_none_or(|p| {
                            self.d.regexes.get(p).is_some_and(|r| r.is_match(&joined))
                        });
                        exact && re
                    });
                    match chosen {
                        Some(v) => {
                            let mut x = BTreeMap::new();
                            x.insert("args", to_value(&args));
                            x.insert("cmd", Value::from(name.to_owned()));
                            if !self.pay_context() {
                                return Outcome::status(v.status);
                            }
                            let ctx = self.context(x);
                            match self.d.templates.render_named(&v.template, &ctx) {
                                Ok(text) => {
                                    let mut o = Outcome::status(v.status);
                                    if v.stderr {
                                        o.stderr = octets::encode(&text).into_owned();
                                    } else {
                                        o.stdout = octets::encode(&text).into_owned();
                                    }
                                    if let Some(t) = v.timing.or(timing) {
                                        o.delay_ms = t.draw(
                                            self.ctx.env.as_ref(),
                                            self.ctx.limits.max_delay_ms,
                                        );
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
                                o.stderr = octets::encode(&t).into_owned();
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
                        o.stderr = octets::encode(&t).into_owned();
                    }
                    o.missing = Some(MissReason::NotCaptured);
                    o
                }
            };
            let max = self.output_bound();
            self.output_cut |= o.stdout.len() > max;
            o.stdout.truncate(max);
            o
        })
    }

    /// Whether what a command writes is kept for a file, a pipe or a substitution.
    pub(super) fn gathers(&self) -> bool {
        self.capture > 0 || self.gathered
    }

    /// How much of what a command writes is held. What goes to the client is cut at
    /// `max_output_bytes`. What is gathered for a file, a pipe or a substitution is held up
    /// to one byte over `max_file_bytes`, so that what cannot be kept whole is seen to be
    /// too long rather than taken for all there was.
    pub(super) fn output_bound(&self) -> usize {
        let max = self.ctx.limits.max_output_bytes;
        if !self.gathers() {
            return max;
        }
        max.max(self.ctx.limits.max_file_bytes.saturating_add(1))
    }

    /// Remembers that output gathered on the side was cut at the limit.
    pub(super) fn note_cut(&mut self, sub: &Response) {
        self.output_cut |= sub.truncated();
    }

    // -----------------------------------------------------------------------------------
    // Execution of files
    // -----------------------------------------------------------------------------------

    /// Interprets a script (text): with `same_shell` in the current shell (`.`), else in a
    /// child of it (`sh file`, `./file`, `curl … | sh`), which sees the exported variables
    /// only and whose `$0` is `arg0`.
    /// The warnings for here-documents ended by the end of a script.
    pub(super) fn report_heredoc_eof(&mut self, delimiters: &[String], out: &mut Response) {
        let shell = self.d.dialect.shell_name.clone();
        for d in delimiters {
            let mut x = BTreeMap::new();
            x.insert("delimiter", Value::from(d.clone()));
            if let Some(t) = self.text(&shell, "heredoc_eof", x) {
                out.push(
                    Stream::Stderr,
                    &octets::encode(&t),
                    0,
                    self.ctx.limits.max_output_bytes,
                );
            }
        }
    }

    /// Sets the variables the running shell has of its own.
    fn set_shell_variables(&mut self) -> Result<(), DialectError> {
        let d = self.d.clone();
        for (k, t) in &d.dialect.variables {
            let ctx = self.context(BTreeMap::new());
            let v = d
                .templates
                .render_inline(t, &ctx)
                .map_err(|err| DialectError::new(format!("variables.{k}"), err.to_string()))?;
            self.set_var(k.clone(), v);
        }
        for k in &d.dialect.readonly_variables {
            self.vars.set_readonly(k);
        }
        Ok(())
    }

    /// The dialect of a child shell started as `name` (a name or a path), when it is not
    /// that of the running shell.
    pub(super) fn dialect_of_child(&self, name: &str) -> Option<Arc<CompiledShell>> {
        let base = name.rsplit('/').next().unwrap_or(name);
        let d = match self.login_d.interpreter(base) {
            Some(d) => d,
            None if base == self.login_d.dialect.shell_name => &self.login_d,
            None => return None,
        };
        (!Arc::ptr_eq(d, &self.d)).then(|| d.clone())
    }

    /// Starts a child shell (`sh …`): a subshell with variables, functions, options and
    /// parameters of its own, which answers as the shell of the name it was started under.
    pub(super) fn enter_child_shell(
        &mut self,
        args: Vec<String>,
        arg0: Option<String>,
        interpreter: &str,
    ) -> ChildShell {
        let scope = self.enter_subshell();
        let dialect = self
            .dialect_of_child(interpreter)
            .map(|d| std::mem::replace(&mut self.d, d));
        self.vars = self.vars.child();
        self.funcs = IndexMap::new();
        self.dir_stack = Vec::new();
        self.hashed = IndexMap::new();
        self.subshell_level = 0;
        // A child shell inherits no alias; `eval` and `.` run here.
        self.aliases = Arc::default();
        self.opts = std::mem::take(&mut self.child_opts);
        // A new shell starts with `$?` of 0.
        self.status = 0;
        self.positional = self.bounded_args(args);
        self.arg0 = arg0;
        self.redirect = None;
        // A variable template that does not render leaves the variable unset.
        let _ = self.set_shell_variables();
        let saved = ChildShell {
            scope,
            dialect,
            interactive: std::mem::replace(&mut self.interactive, false),
            locals: std::mem::take(&mut self.locals),
            func_depth: std::mem::take(&mut self.func_depth),
            loop_depth: std::mem::take(&mut self.loop_depth),
            killed: self.killed.take(),
            in_script: self.in_script,
            piped: self.piped,
        };
        self.piped = std::mem::take(&mut self.next_is_piped);
        self.in_script = std::mem::take(&mut self.next_is_script);
        self.depth += 1;
        saved
    }

    pub(super) async fn leave_child_shell(
        &mut self,
        saved: ChildShell,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) {
        // A signal to the child ends the child only.
        self.killed = saved.killed;
        // The traps of a child run as it ends, in its own words.
        self.leave_subshell(saved.scope, out, io).await;
        if let Some(d) = saved.dialect {
            self.d = d;
        }
        self.depth -= 1;
        self.interactive = saved.interactive;
        self.locals = saved.locals;
        self.func_depth = saved.func_depth;
        self.loop_depth = saved.loop_depth;
        self.in_script = saved.in_script;
        self.piped = saved.piped;
    }

    pub(super) async fn interpret(
        &mut self,
        src: &[u8],
        args: Vec<String>,
        arg0: Option<String>,
        out: &mut Response,
        io: &mut dyn Interaction,
        interpreter: Option<&str>,
    ) -> Outcome {
        let mut o = Outcome::default();
        if self.depth >= self.ctx.limits.max_nesting {
            return self.nesting_refused("script");
        }
        if !self.ctx.meter.work(64 + src.len() as u64) {
            return o;
        }
        let mut sub = Response::default();
        // `interpreter` starts a child shell; without one the script runs in this shell.
        if interpreter.is_none() {
            let parsed = syntax::parse_program(src, self.script_limits(), &self.parse_options());
            self.report_heredoc_eof(&parsed.heredoc_eof, &mut sub);
            // `. file` without arguments keeps the caller's positional parameters.
            let saved_pos = (!args.is_empty()).then(|| {
                let args = self.bounded_args(args);
                std::mem::replace(&mut self.positional, args)
            });
            self.trace_depth += 1;
            if self.direct {
                self.depth += 1;
                if let Some(e) = self.run_parsed(&parsed, src, out, io).await {
                    self.status = e.status;
                    self.emit_out(out, &e.stdout);
                    self.emit_err(out, &e.stderr);
                }
                self.depth -= 1;
            } else {
                let redirect = self.redirect.take();
                self.depth += 1;
                self.capture += 1;
                if let Some(e) = self.run_parsed(&parsed, src, &mut sub, io).await {
                    self.status = e.status;
                    self.emit_out(&mut sub, &e.stdout);
                    self.emit_err(&mut sub, &e.stderr);
                }
                self.capture -= 1;
                self.depth -= 1;
                self.redirect = redirect;
            }
            self.trace_depth -= 1;
            if self.flow == Flow::Return {
                self.flow = Flow::None;
            }
            if let Some(p) = saved_pos {
                self.positional = p;
            }
        } else {
            let level = std::mem::take(&mut self.trace_depth);
            let saved = self.enter_child_shell(args, arg0, interpreter.unwrap_or_default());
            let parsed = syntax::parse_program(src, self.script_limits(), &self.parse_options());
            self.report_heredoc_eof(&parsed.heredoc_eof, &mut sub);
            self.capture += 1;
            if let Some(e) = self.run_parsed(&parsed, src, &mut sub, io).await {
                self.status = e.status;
                self.emit_out(&mut sub, &e.stdout);
                self.emit_err(&mut sub, &e.stderr);
            }
            self.leave_child_shell(saved, &mut sub, io).await;
            self.capture -= 1;
            self.trace_depth = level;
        }
        out.degrade_to(sub.source);
        self.note_cut(&sub);
        o.stdout = sub.stdout();
        o.stderr = sub.stderr();
        o.delay_ms = sub.total_delay_ms();
        o.status = self.status;
        o
    }

    /// Whether a `#!` line starts its program through `env`.
    fn through_env(data: &[u8]) -> bool {
        data.strip_prefix(b"#!")
            .and_then(|rest| rest.split(|b| *b == b'\n').next())
            .and_then(|line| {
                String::from_utf8_lossy(line)
                    .split_whitespace()
                    .next()
                    .map(|p| p.rsplit('/').next() == Some("env"))
            })
            .unwrap_or(false)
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
            // `#!` with nothing after it names no program: the shell runs the file.
            return ExecKind::Script {
                interpreter: (!interp.is_empty()).then(|| interp.to_owned()),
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
        let argv_s: Vec<String> = argv.iter().map(|a| octets::decode(a)).collect();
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
                // A shell given a script that is not there may say it its own way.
                let key = if via.is_some() && self.d.text(&shell, "script_not_found").is_some() {
                    "script_not_found"
                } else {
                    "exec_not_found"
                };
                self.fail_path(&mut o, &shell, key, path_s, 127);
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
        self.pay_read(&p);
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
            // Without a `#!` line the running shell runs the script itself.
            let script_shell = match &kind {
                ExecKind::Script {
                    interpreter: Some(i),
                } => i.clone(),
                _ => self.d.dialect.shell_name.clone(),
            };
            let args = argv_s.iter().skip(1).cloned().collect();
            self.direct = false;
            self.next_is_script = true;
            let o = self
                .interpret(
                    &data,
                    args,
                    Some(path_s.to_owned()),
                    out,
                    io,
                    Some(&script_shell),
                )
                .await;
            self.next_is_script = false;
            return o;
        }
        let key = match &kind {
            ExecKind::Script { .. } if is_shell_script => "exec_script",
            ExecKind::Script { interpreter } => {
                let program = interpreter.as_deref().unwrap_or_default();
                let there = if program.contains('/') {
                    self.path(program).and_then(|p| self.fs.stat(&p)).is_ok()
                } else {
                    self.find_in_path(program).is_some()
                };
                if there {
                    // The program is there and is not emulated: what it would print is
                    // not known.
                    report(self, Some(sha), kind_name, detail, "outcome");
                    o.missing = Some(MissReason::NotCaptured);
                    return o;
                }
                if Self::through_env(&data) {
                    "exec_env_missing"
                } else {
                    "exec_script_other"
                }
            }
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
        // A program that cannot be started is never a success.
        let code = if key.starts_with("exec_script_other") || key == "exec_env_missing" {
            127
        } else {
            0
        };
        self.fail(&mut o, &shell, key, x, code);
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
            // Every Tab lists the directory again.
            if let Ok(d) = dir
                && !self.ctx.meter.session_spent()
                && let Ok(entries) = self.fs.read_dir(&d)
                && self.ctx.meter.between_lines(
                    entries.len() as u64 * 32,
                    entries.iter().map(|e| e.name.len() + 64).sum(),
                )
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

/// Steps one match through the public [`fnmatch`] may take.
const MATCH_STEPS: u64 = 1_000_000;

/// Words that are part of a shell and are no program: `exec` cannot run one.
const SHELL_WORDS: &[&str] = &[
    ".",
    ":",
    "alias",
    "bg",
    "break",
    "cd",
    "command",
    "continue",
    "declare",
    "eval",
    "exec",
    "exit",
    "export",
    "fg",
    "getopts",
    "history",
    "jobs",
    "let",
    "local",
    "mapfile",
    "read",
    "readarray",
    "readonly",
    "return",
    "set",
    "shift",
    "source",
    "trap",
    "type",
    "typeset",
    "ulimit",
    "umask",
    "unalias",
    "unset",
    "wait",
];

/// Shell pattern matching (`*`, `?`, `[…]`); `active[i]` is false for quoted bytes.
pub fn fnmatch(pat: &[u8], active: &[bool], name: &[u8]) -> bool {
    let mut steps = 0u64;
    match_by(pat, active, name, |n| {
        steps = steps.saturating_add(n);
        steps <= MATCH_STEPS
    })
}

/// [`fnmatch`] inside a session: its steps are the line's work.
pub(super) fn fnmatch_metered(pat: &[u8], active: &[bool], name: &[u8], meter: &Meter) -> bool {
    match_by(pat, active, name, |n| meter.work(n))
}

/// The matcher. `charge` is told of the steps taken, in batches, and ends the match by
/// returning `false`.
fn match_by(pat: &[u8], active: &[bool], name: &[u8], mut charge: impl FnMut(u64) -> bool) -> bool {
    let (mut p, mut n) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    let mut steps = 0u64;
    while n < name.len() {
        steps = steps.saturating_add(1);
        if steps >= 1024 {
            if !charge(steps) {
                return false;
            }
            steps = 0;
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
                let tail = pat.get(p..).unwrap_or_default();
                if let Some((ok, len)) = bracket(tail, name.get(n).copied().unwrap_or(0)) {
                    steps = steps.saturating_add(len as u64);
                    if ok {
                        p += len;
                        n += 1;
                        continue;
                    }
                } else {
                    // An unclosed bracket is read to the end of the pattern every time.
                    steps = steps.saturating_add(tail.len() as u64);
                    if name.get(n) == Some(&b'[') {
                        p += 1;
                        n += 1;
                        continue;
                    }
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
            None => break,
        }
    }
    if !charge(steps.saturating_add(1)) || n < name.len() {
        return false;
    }
    while pat.get(p) == Some(&b'*') && active.get(p) == Some(&true) {
        p += 1;
    }
    p == pat.len()
}

/// Matches one byte against a bracket expression at the start of `pat`. Returns whether it
/// matched and the expression's length, or `None` if the bracket is not closed.
pub(super) fn bracket(pat: &[u8], c: u8) -> Option<(bool, usize)> {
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
