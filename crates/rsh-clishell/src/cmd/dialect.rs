//! YAML model of a Windows `cmd.exe` dialect.
//!
//! The engine implements the mechanisms (percent and delayed expansion, `&` `&&` `||`,
//! pipes, redirections, `if`, `for`, drive letters over the virtual filesystem); every text
//! an attacker sees is here: the prompt, banners, error messages, the `dir` layout, the
//! output of the identity and inventory commands, exit statuses.

use std::sync::Arc;

use indexmap::IndexMap;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::engine::Provenance;
use crate::error::{ClishellError, DialectError};
use crate::shell::{CommandSpec, VPath};
use crate::template::{TemplateSyntax, Templates};
use crate::term::TerminalSpec;
use crate::timefmt::Locale;

/// Names of the built-ins implemented in Rust. A dialect maps its command names to them
/// (`md` → `mkdir`, `erase` → `del`, `chdir` → `cd`).
pub const CMD_BUILTINS: &[&str] = &[
    "dir",
    "type",
    "cd",
    "echo",
    "set",
    "whoami",
    "hostname",
    "ipconfig",
    "systeminfo",
    "tasklist",
    "net",
    "ver",
    "copy",
    "del",
    "mkdir",
    "more",
    "findstr",
    "where",
    "cls",
    "exit",
    "rem",
    "cmd",
    "setlocal",
    "endlocal",
    "call",
    "goto",
    "shift",
    "start",
    "pushd",
    "popd",
    "ren",
    "move",
    "rmdir",
    "attrib",
    "xcopy",
    "certutil",
    "bitsadmin",
    "powershell",
    "find",
    "sort",
    "reg",
    "sc",
    "schtasks",
    "wmic",
];

fn lf() -> String {
    "\n".to_owned()
}

/// A `cmd.exe` dialect.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CmdDialect {
    pub name: String,
    #[serde(default)]
    pub provenance: Provenance,
    pub terminal: TerminalSpec,
    #[serde(default)]
    pub syntax: TemplateSyntax,
    #[serde(default)]
    pub locale: Locale,
    /// Prompt template. Context: `cwd` (`C:\inetpub`), `drive`, `user`, `facts`, `env`,
    /// `status`.
    pub prompt: String,
    /// Printed when an interactive session starts, and by `cmd` without `/c` (template).
    #[serde(default)]
    pub banner: Option<String>,
    /// Printed when the session ends by `exit` (template).
    #[serde(default)]
    pub logout_text: Option<String>,
    /// Line end of output when no terminal translates `\n` (exec and webshell answers).
    #[serde(default = "lf")]
    pub newline: String,
    /// Initial environment (templates, in order). Names are case-insensitive.
    #[serde(default)]
    pub env: IndexMap<String, String>,
    /// Drive letter → virtual directory holding that drive's root (`C: /c`).
    pub drives: IndexMap<String, String>,
    /// Delayed expansion (`!VAR!`) on from the start (as with `cmd /v:on`).
    #[serde(default)]
    pub delayed_expansion: bool,
    /// The extensions tried for a program while `PATHEXT` is unset.
    #[serde(default)]
    pub pathext: String,
    /// Commands that exist, and how each is answered (names lower case).
    pub commands: IndexMap<String, CommandSpec>,
    /// The command list was captured exhaustively: an unknown command gets the dialect's
    /// `not_recognized` text as an exact answer instead of being a miss.
    #[serde(default)]
    pub commands_complete: bool,
    /// Named templates (`template:` variants).
    #[serde(default)]
    pub templates: IndexMap<String, String>,
    /// Messages, looked up as `<command>.<key>` then `<key>` (templates).
    #[serde(default)]
    pub texts: IndexMap<String, String>,
    /// Exit statuses (`ERRORLEVEL`), looked up like texts.
    #[serde(default)]
    pub statuses: IndexMap<String, i32>,
    /// Settings of built-ins, looked up like texts (`dir.dot_entries`, `date_format`…).
    #[serde(default)]
    pub options: IndexMap<String, Json>,
    /// Static data for templates (`data`).
    #[serde(default)]
    pub data: Json,
}

/// What the session runs as and on.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CmdPersona {
    /// Facts for templates: `hostname`, `domain`, `users`, `processes`, `interfaces`…
    #[serde(default)]
    pub facts: Json,
    /// Account the session runs as (the principal reported in events).
    pub user: String,
    /// Starting directory, Windows form (`C:\inetpub\wwwroot`).
    pub cwd: String,
    /// Owner of files the session creates in the virtual filesystem.
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
}

/// A loaded, validated `cmd` dialect.
#[derive(Debug)]
pub struct CompiledCmd {
    pub dialect: CmdDialect,
    pub templates: Templates,
    /// Compiled `args_regex` by pattern.
    pub regexes: std::collections::HashMap<String, Regex>,
    /// Drive letter (upper case) → root directory.
    pub drives: Vec<(char, VPath)>,
}

impl CompiledCmd {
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
    pub fn option(&self, cmd: &str, key: &str) -> Option<&Json> {
        let o = &self.dialect.options;
        o.get(&format!("{cmd}.{key}")).or_else(|| o.get(key))
    }

    /// Root directory of a drive.
    pub fn drive_root(&self, drive: char) -> Option<&VPath> {
        let d = drive.to_ascii_uppercase();
        self.drives.iter().find(|(c, _)| *c == d).map(|(_, p)| p)
    }
}

impl CmdDialect {
    /// Parses a YAML dialect.
    pub fn from_yaml(src: &str) -> Result<Self, ClishellError> {
        serde_yaml_ng::with::singleton_map_recursive::deserialize(
            serde_yaml_ng::Deserializer::from_str(src),
        )
        .map_err(|e| ClishellError::Parse {
            what: "cmd dialect",
            detail: e.to_string(),
        })
    }

    /// Validates and compiles.
    pub fn compile(self, fuel: u64) -> Result<Arc<CompiledCmd>, DialectError> {
        self.terminal.validate("terminal")?;
        let templates = Templates::new(&self.templates, &self.syntax, fuel, &self.locale)?;
        templates.check_inline(&self.prompt, "prompt")?;
        for (k, t) in [("banner", &self.banner), ("logout_text", &self.logout_text)] {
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
        if self.newline.is_empty() {
            return Err(DialectError::new("newline", "empty"));
        }
        let mut drives = Vec::new();
        for (k, v) in &self.drives {
            let loc = format!("drives.{k}");
            let mut chars = k.chars();
            let (Some(c), None) = (chars.next(), chars.next()) else {
                return Err(DialectError::new(&loc, "a drive is one letter"));
            };
            if !c.is_ascii_alphabetic() {
                return Err(DialectError::new(&loc, "a drive is one letter"));
            }
            let root = VPath::parse(v).map_err(|e| DialectError::new(&loc, e.to_string()))?;
            drives.push((c.to_ascii_uppercase(), root));
        }
        if drives.is_empty() {
            return Err(DialectError::new("drives", "at least one drive"));
        }
        let mut regexes = std::collections::HashMap::new();
        for (name, spec) in &self.commands {
            let loc = format!("commands.{name}");
            if name.is_empty()
                || name.chars().any(char::is_whitespace)
                || name.chars().any(|c| c.is_ascii_uppercase())
            {
                return Err(DialectError::new(&loc, "invalid command name (lower case)"));
            }
            match spec {
                CommandSpec::Builtin { implementation } => {
                    let imp = implementation.as_deref().unwrap_or(name);
                    if !CMD_BUILTINS.contains(&imp) {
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
                                .case_insensitive(true)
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
        Ok(Arc::new(CompiledCmd {
            dialect: self,
            templates,
            regexes,
            drives,
        }))
    }
}
