//! YAML model of a Unix-like shell dialect.
//!
//! The shell engine implements *mechanisms* (parsing, expansion, pipes, a filesystem walk);
//! every text, format and outcome an attacker sees is in this document: which commands
//! exist, what each prints, error messages, the long-listing layout, date formats, download
//! tool messages and exit statuses, and what "running" a dropped file looks like.

use std::sync::Arc;

use indexmap::IndexMap;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::engine::{Provenance, Timing};
use crate::error::{ClishellError, DialectError};
use crate::template::{TemplateSyntax, Templates};
use crate::term::TerminalSpec;
use crate::timefmt::Locale;

/// Names of the built-ins implemented in Rust. A dialect maps its command names to them.
pub const BUILTINS: &[&str] = &[
    "cd",
    "pwd",
    "pushd",
    "popd",
    "dirs",
    "hash",
    "disown",
    "suspend",
    "caller",
    "compgen",
    "builtin",
    "echo",
    "printf",
    "export",
    "unset",
    "env",
    "true",
    "false",
    "exit",
    "history",
    "which",
    "type",
    "command",
    "sleep",
    "ls",
    "cat",
    "head",
    "tail",
    "wc",
    "grep",
    "sort",
    "uniq",
    "cut",
    "tr",
    "awk",
    "base64",
    "base32",
    "truncate",
    "shred",
    "su",
    "sudo",
    "touch",
    "mkdir",
    "rm",
    "rmdir",
    "cp",
    "mv",
    "chmod",
    "ln",
    "wget",
    "curl",
    "tftp",
    "ftpget",
    "sh",
    "source",
    "busybox",
    "nohup",
    "test",
    "read",
    "local",
    "return",
    "shift",
    "set",
    "break",
    "continue",
    "eval",
    "let",
    "jobs",
    "wait",
    "seq",
    "expr",
    "stat",
    "trap",
    "kill",
    "exec",
    "declare",
    "fg",
    "bg",
    "readonly",
    "getopts",
    "mapfile",
    "readarray",
    "dd",
    "tee",
    "xargs",
    "sed",
    "md5sum",
    "sha1sum",
    "sha256sum",
    "sha224sum",
    "sha384sum",
    "sha512sum",
    "tty",
    "stty",
    "cmp",
    "diff",
    "fold",
    "sysctl",
    "shuf",
    "factor",
    "comm",
    "install",
    "more",
    "whereis",
    "ssh",
    "od",
    "hexdump",
    "xxd",
    "strings",
    "umask",
    "ulimit",
    "alias",
    "unalias",
    "date",
    "uname",
    "whoami",
    "id",
    "groups",
    "hostname",
    "nproc",
    "getconf",
    "free",
    "df",
    "du",
    "uptime",
    "mount",
    "w",
    "who",
    "users",
    "ps",
    "top",
    "pgrep",
    "pidof",
    "pkill",
    "killall",
    "find",
    "chpasswd",
    "passwd",
    "useradd",
    "adduser",
    "openssl",
    "userdel",
    "usermod",
    "groupadd",
    "getent",
    "crontab",
    "chown",
    "chgrp",
    "chattr",
    "lsattr",
    "basename",
    "dirname",
    "readlink",
    "realpath",
    "rev",
    "tac",
    "nl",
    "paste",
    "cksum",
    "timeout",
    "nice",
    "setsid",
    "stdbuf",
    "ionice",
    "mktemp",
    "sync",
    "clear",
    "yes",
    "printenv",
    "arch",
    "logname",
    "times",
    "shopt",
    "time",
];

/// A shell dialect (bash on a distribution, busybox `ash` on an appliance…).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellDialect {
    pub name: String,
    #[serde(default)]
    pub provenance: Provenance,
    pub terminal: TerminalSpec,
    #[serde(default)]
    pub syntax: TemplateSyntax,
    #[serde(default)]
    pub locale: Locale,
    /// Prompt template. Context: `user`, `uid`, `hostname`, `cwd`, `cwd_tilde`, `home`,
    /// `status`, `facts`, `env`.
    pub prompt: String,
    /// Prompt of continuation lines (`PS2`, template, same context as `prompt`). When set,
    /// an interactive session keeps reading lines while the command is unfinished (open
    /// quote, compound command, here-document, trailing `&&` or `|`); when absent such a
    /// line is answered at once, as before.
    #[serde(default)]
    pub continuation_prompt: Option<String>,
    /// Shell grammar beyond simple commands (all off by default).
    #[serde(default)]
    pub grammar: super::syntax::Grammar,
    /// Printed after login (template).
    #[serde(default)]
    pub banner: Option<String>,
    /// Printed when the session ends by `exit`/`logout` (template).
    #[serde(default)]
    pub logout_text: Option<String>,
    /// Initial environment (templates, in order).
    #[serde(default)]
    pub env: IndexMap<String, String>,
    /// Value of `$0`.
    #[serde(default)]
    pub shell_name: String,
    /// Directories whose commands are dialect commands (`/bin/ls` runs `ls`).
    #[serde(default)]
    pub bin_dirs: Vec<String>,
    /// Commands that exist, and how each is answered.
    pub commands: IndexMap<String, CommandSpec>,
    /// The command list was captured exhaustively: an unknown command gets the dialect's
    /// "not found" text as an exact answer instead of being a miss.
    #[serde(default)]
    pub commands_complete: bool,
    /// Named templates (`template:` variants, `ls.long_template`…).
    #[serde(default)]
    pub templates: IndexMap<String, String>,
    /// Messages, looked up as `<command>.<key>` then `<key>` (templates).
    #[serde(default)]
    pub texts: IndexMap<String, String>,
    /// Exit statuses, looked up like texts.
    #[serde(default)]
    pub statuses: IndexMap<String, i32>,
    /// Numeric and boolean settings of built-ins, looked up like texts.
    #[serde(default)]
    pub options: IndexMap<String, serde_json::Value>,
    pub ls: LsSpec,
    #[serde(default)]
    pub echo: EchoSpec,
    #[serde(default)]
    pub exec: ExecSpec,
    /// Static data for templates (`data`).
    #[serde(default)]
    pub data: serde_json::Value,
    /// Shell variables set at the start and not exported, templates like `env` (`UID`,
    /// `BASH_VERSION`).
    #[serde(default)]
    pub variables: IndexMap<String, String>,
    /// Names among `variables` that cannot be changed.
    #[serde(default)]
    pub readonly_variables: Vec<String>,
    /// Variables the shell computes itself. One that is not named does not exist.
    #[serde(default)]
    pub computed: ComputedVars,
    /// How the shells this one starts answer, by the name they are started under (`sh`
    /// where `/bin/sh` is another program than the login shell), each given as what differs
    /// from this dialect. A name that is not here keeps this dialect.
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub interpreters: IndexMap<String, Interpreter>,
}

/// What a child shell of another kind changes in the dialect of the shell that starts it.
/// What is not given stays as it is; in the maps, a `null` removes a key.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Interpreter {
    pub shell_name: Option<String>,
    /// Replaces the grammar.
    pub grammar: Option<super::syntax::Grammar>,
    /// Replaces the variables the shell sets for itself.
    pub variables: Option<IndexMap<String, String>>,
    pub readonly_variables: Option<Vec<String>>,
    pub computed: Option<ComputedVars>,
    pub echo: Option<EchoSpec>,
    pub commands: IndexMap<String, Option<CommandSpec>>,
    pub templates: IndexMap<String, Option<String>>,
    pub texts: IndexMap<String, Option<String>>,
    pub statuses: IndexMap<String, Option<i32>>,
    pub options: IndexMap<String, Option<serde_json::Value>>,
}

/// Writes `changes` over `map`: a value replaces or adds, `null` removes.
fn overlay<V: Clone>(map: &mut IndexMap<String, V>, changes: &IndexMap<String, Option<V>>) {
    for (key, value) in changes {
        match value {
            Some(v) => {
                map.insert(key.clone(), v.clone());
            }
            None => {
                map.shift_remove(key);
            }
        }
    }
}

impl Interpreter {
    /// The dialect of the child shell: `base` with these changes.
    pub fn apply(&self, base: &ShellDialect) -> ShellDialect {
        let mut d = base.clone();
        d.interpreters = IndexMap::new();
        if let Some(v) = &self.shell_name {
            d.shell_name.clone_from(v);
        }
        if let Some(v) = &self.grammar {
            d.grammar.clone_from(v);
        }
        if let Some(v) = &self.variables {
            d.variables.clone_from(v);
        }
        if let Some(v) = &self.readonly_variables {
            d.readonly_variables.clone_from(v);
        }
        if let Some(v) = &self.computed {
            d.computed.clone_from(v);
        }
        if let Some(v) = &self.echo {
            d.echo.clone_from(v);
        }
        overlay(&mut d.commands, &self.commands);
        overlay(&mut d.templates, &self.templates);
        overlay(&mut d.texts, &self.texts);
        overlay(&mut d.statuses, &self.statuses);
        overlay(&mut d.options, &self.options);
        d
    }
}

/// Names and limits of the variables a shell computes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ComputedVars {
    /// A new number at every read (`RANDOM`).
    pub random: Option<String>,
    /// The largest number `random` gives.
    pub random_max: u32,
    /// An array of the statuses of the last pipeline's commands (`PIPESTATUS`).
    pub pipeline_status: Option<String>,
    /// The number of the line being run (`LINENO`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_number: Option<String>,
    /// Whole seconds since the shell started (`SECONDS`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seconds: Option<String>,
    /// The process id of the running shell or subshell (`BASHPID`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_id: Option<String>,
}

/// How a command is answered.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CommandSpec {
    /// A Rust built-in (`impl` defaults to the command name).
    Builtin {
        #[serde(default, rename = "impl")]
        implementation: Option<String>,
    },
    /// Output rendered from a template, chosen by the arguments.
    Template {
        variants: Vec<Variant>,
        #[serde(default)]
        timing: Option<Timing>,
    },
    /// Runs another command line prefix (`ll` → `ls -l`).
    Alias { to: Vec<String> },
    /// Exists, but its output was not captured: a miss.
    Miss,
}

/// One captured invocation of a template command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Variant {
    /// Exact arguments; absent means any.
    #[serde(default)]
    pub args: Option<Vec<String>>,
    /// Regular expression the arguments joined by one space must match.
    #[serde(default)]
    pub args_regex: Option<String>,
    /// Named template.
    pub template: String,
    #[serde(default)]
    pub status: i32,
    /// Write to standard error instead of standard output.
    #[serde(default)]
    pub stderr: bool,
    #[serde(default)]
    pub timing: Option<Timing>,
}

/// Sort order of `ls`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LsSort {
    /// Byte order (`C` locale).
    #[default]
    Bytewise,
    /// Case-insensitive, ignoring leading dots and punctuation (UTF-8 locales of glibc,
    /// approximately).
    Folded,
}

/// `ls` layout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LsSpec {
    /// Named template of `ls -l`. Context: `entries` (`mode`, `nlink`, `owner`, `group`,
    /// `size`, `size_h`, `date`, `name`, `display`, `kind`, `mtime`, `inode`, `blocks`),
    /// `widths` (max length of each of those fields), `total` (1 KiB blocks), `is_dir`,
    /// `flags`.
    pub long_template: String,
    /// `strftime` format for times within `recent_secs` before now.
    pub date_recent: String,
    pub date_old: String,
    pub recent_secs: i64,
    #[serde(default)]
    pub sort: LsSort,
    /// Spaces between columns of the short format.
    pub column_gap: usize,
    /// Header before a directory's listing when several are listed (template, `path`).
    pub dir_header: String,
    /// Blank line between directory listings.
    #[serde(default = "yes")]
    pub blank_between: bool,
    /// `-h` sizes with one decimal, rounded to nearest, at every magnitude (BusyBox),
    /// rather than GNU's two significant digits rounded up.
    #[serde(default)]
    pub human_one_decimal: bool,
}

fn yes() -> bool {
    true
}

/// `echo` behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EchoSpec {
    /// Backslash escapes interpreted without `-e` (dash, busybox with `sh` defaults vary).
    pub escapes_by_default: bool,
    /// `-n`, `-e`, `-E` are options (otherwise printed).
    pub options: bool,
    /// `\xHH` is understood.
    pub hex_escapes: bool,
    /// `\NNN` is an octal escape, without the leading `0` of `\0NNN`.
    pub octal_without_zero: bool,
    /// The letters that are options (all of `neE` when unset; dash takes only `n`).
    pub option_letters: Option<String>,
}

impl Default for EchoSpec {
    fn default() -> Self {
        Self {
            escapes_by_default: false,
            options: true,
            hex_escapes: true,
            octal_without_zero: false,
            option_letters: None,
        }
    }
}

/// How a script is "run".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptMode {
    /// Interpret it with the emulator.
    #[default]
    Interpret,
    /// Answer with the `exec.script` text and status.
    Outcome,
}

/// Execution of dropped files.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExecSpec {
    pub script: ScriptMode,
    /// Interpreter names (basename of the `#!` program) the emulator interprets.
    pub shells: Vec<String>,
}

/// A loaded, validated shell dialect.
#[derive(Debug)]
pub struct CompiledShell {
    pub dialect: ShellDialect,
    pub templates: Templates,
    /// Compiled `args_regex` by pattern.
    pub regexes: std::collections::HashMap<String, Regex>,
    /// The dialects of the child shells named in [`ShellDialect::interpreters`].
    interpreters: IndexMap<String, Arc<CompiledShell>>,
}

impl CompiledShell {
    /// The dialect of a child shell started as `name`, when it differs from this one.
    pub fn interpreter(&self, name: &str) -> Option<&Arc<CompiledShell>> {
        self.interpreters.get(name)
    }

    /// A text template by `<cmd>.<key>` then `<key>`.
    pub fn text(&self, cmd: &str, key: &str) -> Option<&str> {
        let t = &self.dialect.texts;
        t.get(&format!("{cmd}.{key}"))
            .or_else(|| t.get(key))
            .map(String::as_str)
    }

    /// An exit status by `<cmd>.<key>` then `<key>`.
    pub fn status(&self, cmd: &str, key: &str) -> Option<i32> {
        let s = &self.dialect.statuses;
        s.get(&format!("{cmd}.{key}"))
            .or_else(|| s.get(key))
            .copied()
    }

    /// A setting by `<cmd>.<key>` then `<key>`.
    pub fn option(&self, cmd: &str, key: &str) -> Option<&serde_json::Value> {
        let o = &self.dialect.options;
        o.get(&format!("{cmd}.{key}")).or_else(|| o.get(key))
    }
}

impl ShellDialect {
    /// Parses a YAML dialect.
    pub fn from_yaml(src: &str) -> Result<Self, ClishellError> {
        // Externally tagged enums (actions) are written as one-key maps: `- ask: {…}`.
        serde_yaml_ng::with::singleton_map_recursive::deserialize(
            serde_yaml_ng::Deserializer::from_str(src),
        )
        .map_err(|e| ClishellError::Parse {
            what: "shell dialect",
            detail: e.to_string(),
        })
    }

    /// What is missing from a dialect that works without it, but looks less like the shell
    /// it stands for.
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        if self.continuation_prompt.is_none() {
            w.push(
                "continuation_prompt is absent: an unfinished command is waited for without \
                 a prompt, which no shell does"
                    .to_owned(),
            );
        }
        w
    }

    /// Validates and compiles.
    pub fn compile(self, fuel: u64) -> Result<Arc<CompiledShell>, DialectError> {
        self.terminal.validate("terminal")?;
        for warning in self.warnings() {
            tracing::warn!(dialect = %self.name, "{warning}");
        }
        let templates = Templates::new(&self.templates, &self.syntax, fuel, &self.locale)?;
        templates.check_inline(&self.prompt, "prompt")?;
        for (k, t) in [
            ("banner", &self.banner),
            ("logout_text", &self.logout_text),
            ("continuation_prompt", &self.continuation_prompt),
        ] {
            if let Some(t) = t {
                templates.check_inline(t, k)?;
            }
        }
        for (k, v) in &self.env {
            templates.check_inline(v, &format!("env.{k}"))?;
        }
        for (k, v) in &self.texts {
            templates.check_inline(v, &format!("texts.{k}"))?;
        }
        templates.check_inline(&self.ls.dir_header, "ls.dir_header")?;
        if !templates.has(&self.ls.long_template) {
            return Err(DialectError::new(
                "ls.long_template",
                format!("unknown template {:?}", self.ls.long_template),
            ));
        }
        let mut regexes = std::collections::HashMap::new();
        for (name, spec) in &self.commands {
            let loc = format!("commands.{name}");
            if name.is_empty() || name.contains('/') || name.chars().any(char::is_whitespace) {
                return Err(DialectError::new(&loc, "invalid command name"));
            }
            match spec {
                CommandSpec::Builtin { implementation } => {
                    let imp = implementation.as_deref().unwrap_or(name);
                    if !BUILTINS.contains(&imp) {
                        return Err(DialectError::new(&loc, format!("unknown built-in {imp:?}")));
                    }
                }
                CommandSpec::Template { variants, .. } => {
                    if variants.is_empty() {
                        return Err(DialectError::new(&loc, "no variants"));
                    }
                    for (i, v) in variants.iter().enumerate() {
                        if !templates.has(&v.template) {
                            return Err(DialectError::new(
                                format!("{loc}.variants[{i}]"),
                                format!("unknown template {:?}", v.template),
                            ));
                        }
                        if let Some(p) = &v.args_regex {
                            let re = regex::RegexBuilder::new(&format!("^(?:{p})$"))
                                .size_limit(1 << 20)
                                .build()
                                .map_err(|e| {
                                    DialectError::new(format!("{loc}.variants[{i}]"), e.to_string())
                                })?;
                            regexes.insert(p.clone(), re);
                        }
                    }
                }
                CommandSpec::Alias { to } => {
                    let target = to
                        .first()
                        .ok_or_else(|| DialectError::new(&loc, "empty alias"))?;
                    if !self.commands.contains_key(target) || target == name {
                        return Err(DialectError::new(
                            &loc,
                            format!("alias to unknown command {target:?}"),
                        ));
                    }
                    if matches!(self.commands.get(target), Some(CommandSpec::Alias { .. })) {
                        return Err(DialectError::new(&loc, "alias to an alias"));
                    }
                }
                CommandSpec::Miss => {}
            }
        }
        let mut interpreters = IndexMap::new();
        for (name, changes) in &self.interpreters {
            let child = changes
                .apply(&self)
                .compile(fuel)
                .map_err(|e| DialectError::new(format!("interpreters.{name}"), e.to_string()))?;
            interpreters.insert(name.clone(), child);
        }
        Ok(Arc::new(CompiledShell {
            dialect: self,
            templates,
            regexes,
            interpreters,
        }))
    }
}
