//! YAML model of a network-OS CLI dialect, and its load-time validation.

use std::collections::HashMap;
use std::sync::Arc;

use indexmap::IndexMap;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::engine::{Provenance, Timing};
use crate::error::{ClishellError, DialectError};
use crate::template::{TemplateSyntax, Templates};
use crate::term::TerminalSpec;
use crate::timefmt::Locale;

/// A network-OS CLI dialect: everything product-specific about a command line.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliDialect {
    /// Identifier, for example `fortios-7.2.8`.
    pub name: String,
    #[serde(default)]
    pub provenance: Provenance,
    pub terminal: TerminalSpec,
    #[serde(default)]
    pub syntax: TemplateSyntax,
    #[serde(default)]
    pub locale: Locale,
    #[serde(default)]
    pub matching: MatchingSpec,
    /// Mode the session starts in.
    pub initial_mode: String,
    pub modes: IndexMap<String, ModeSpec>,
    /// Command lists shared by several modes (`include`).
    #[serde(default)]
    pub groups: IndexMap<String, Vec<CommandNode>>,
    /// Named output templates (`output: name`).
    #[serde(default)]
    pub templates: IndexMap<String, String>,
    pub errors: CliErrors,
    pub help: HelpSpec,
    #[serde(default)]
    pub completion: CompletionSpec,
    /// Printed once after login (template).
    #[serde(default)]
    pub banner: Option<String>,
    /// Printed when the session ends by logout (template).
    #[serde(default)]
    pub logout_text: Option<String>,
    /// Actions run on the suspend key (some CLIs map `^Z` to "leave configuration").
    #[serde(default)]
    pub on_suspend: Vec<Action>,
    /// Lines starting with one of these are ignored.
    #[serde(default)]
    pub comment_prefixes: Vec<String>,
    /// Output filters (`| include …`).
    #[serde(default)]
    pub filters: Option<FilterSpec>,
    /// Whether command output goes through the pager unless a node says otherwise.
    #[serde(default = "yes")]
    pub paged_by_default: bool,
    /// Static data available to templates as `data`.
    #[serde(default)]
    pub data: serde_json::Value,
}

fn yes() -> bool {
    true
}

/// Where the caret of an "invalid input" error points.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaretRule {
    /// At the first character of the offending word.
    #[default]
    TokenStart,
    /// At the first character where no keyword of that level can match any more.
    Divergence,
}

/// How words are matched against the command tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MatchingSpec {
    pub case_sensitive: bool,
    /// Accept unique prefixes of keywords.
    pub abbreviate: bool,
    /// Double quotes group words (`"a b"` is one word).
    pub quotes: bool,
    pub caret: CaretRule,
    /// The command tree was captured exhaustively: an unknown word is the product's own
    /// error, not a miss.
    pub tree_complete: bool,
}

impl Default for MatchingSpec {
    fn default() -> Self {
        Self {
            case_sensitive: false,
            abbreviate: true,
            quotes: false,
            caret: CaretRule::TokenStart,
            tree_complete: false,
        }
    }
}

/// `exit` in the initial mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitAtRoot {
    #[default]
    Logout,
    Ignore,
}

/// A CLI mode (operational, privileged, configuration, nested contexts…).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModeSpec {
    /// Prompt template. Context: `config`, `facts`, `vars`, `session`, `mode`…
    pub prompt: String,
    /// Groups whose commands are available here (after this mode's own commands).
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub commands: Vec<CommandNode>,
    /// What `exit` does when this mode is the only one on the stack.
    #[serde(default)]
    pub exit_at_root: ExitAtRoot,
}

/// Error texts (templates). Context: `line`, `token`, `column` (0-based character offset of
/// the marker in the line), `prompt`, `prompt_width`, `marker` (= `prompt_width + column`),
/// `candidates`, plus the usual `config`, `facts`, `vars`…
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliErrors {
    pub invalid_input: String,
    pub ambiguous: String,
    pub incomplete: String,
    /// Used instead of `invalid_input` when the first word is unknown.
    #[serde(default)]
    pub unknown_command: Option<String>,
    /// Default answer for a command declared `miss` (not captured). Falls back to
    /// `unknown_command`, then `invalid_input` at column 0.
    #[serde(default)]
    pub not_captured: Option<String>,
}

/// Layout of `?` help.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelpSpec {
    /// After a space: what may come next. Context: `items` (`name`, `help`), `width`
    /// (longest name), `line`.
    pub list: String,
    /// Right after a partial word: matching keywords. Context: `items`, `width`, `partial`.
    pub partial: String,
    /// Shown when a partial word matches nothing (template); default: `invalid_input`.
    #[serde(default)]
    pub no_match: Option<String>,
    /// Item name meaning "the command can end here", for example `<cr>`.
    #[serde(default)]
    pub cr_label: Option<String>,
    #[serde(default)]
    pub cr_help: String,
    /// Sort items by name (otherwise dialect order).
    #[serde(default)]
    pub sort: bool,
    /// Put `<cr>` first instead of last.
    #[serde(default)]
    pub cr_first: bool,
}

/// What Tab does when several completions exist.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AmbiguousCompletion {
    #[default]
    Bell,
    List,
    Nothing,
}

/// Tab completion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CompletionSpec {
    pub append_space: bool,
    pub on_ambiguous: AmbiguousCompletion,
    /// Bell when nothing matches.
    pub bell_on_none: bool,
    /// Listing template for `list`. Context: `items`, `width`.
    pub list: Option<String>,
}

impl Default for CompletionSpec {
    fn default() -> Self {
        Self {
            append_space: true,
            on_ambiguous: AmbiguousCompletion::Bell,
            bell_on_none: true,
            list: None,
        }
    }
}

/// Output filters after a separator word (`show run | include ntp`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilterSpec {
    /// The separator word, for example `|`.
    pub separator: String,
    pub commands: Vec<FilterCommand>,
}

/// One filter keyword.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilterCommand {
    pub kw: String,
    #[serde(default)]
    pub help: String,
    pub op: FilterOp,
    /// For `count`: output template (context `count`).
    #[serde(default)]
    pub template: Option<String>,
}

/// Filter operation (mechanism; names and texts are data).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterOp {
    /// Lines matching the regular expression.
    Include,
    /// Lines not matching.
    Exclude,
    /// From the first matching line on.
    Begin,
    /// Number of matching lines, rendered with the filter's template.
    Count,
}

/// A node of the command tree: a keyword or a typed argument.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandNode {
    #[serde(default)]
    pub kw: Option<String>,
    #[serde(default)]
    pub arg: Option<ArgSpec>,
    #[serde(default)]
    pub help: String,
    /// Not shown by help or completion (still accepted).
    #[serde(default)]
    pub hidden: bool,
    /// Shortest accepted abbreviation, if the product has one.
    #[serde(default)]
    pub min_abbrev: Option<usize>,
    #[serde(default)]
    pub children: Vec<CommandNode>,
    /// What happens when the line ends here. Absent: the command is incomplete here.
    #[serde(default, rename = "do")]
    pub actions: Option<Vec<Action>>,
    #[serde(default)]
    pub timing: Option<Timing>,
    #[serde(default)]
    pub paged: Option<bool>,
}

/// A typed argument.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ArgSpec {
    /// Name under which the value is available as `args.<name>`.
    pub name: String,
    /// Name shown by help, for example `WORD` or `<1-4094>`.
    #[serde(default)]
    pub label: Option<String>,
    #[serde(flatten)]
    pub kind: ArgType,
}

/// Argument types (validation is mechanism; labels and help are data).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ArgType {
    /// Any single word. `complete` lists completion candidates.
    Word {
        #[serde(default)]
        complete: Option<KeyRef>,
    },
    /// The rest of the line, verbatim.
    Line,
    Int {
        min: i64,
        max: i64,
    },
    Ipv4,
    /// `A.B.C.D/N`.
    Ipv4Prefix,
    Ipv6,
    /// `aa:bb:cc:dd:ee:ff`, `aa-bb-…` or `aabb.ccdd.eeff`.
    Mac,
    /// One of a fixed list (exact match, or unique prefix if abbreviation is on).
    Choice {
        values: Vec<String>,
    },
    /// One of the keys found at a location of the configuration, facts or data.
    Keys {
        from: KeyRef,
    },
    Regex {
        pattern: String,
    },
}

/// A set of names found in a document (`config`, `facts` or `data`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRef {
    pub source: KeySource,
    pub path: Vec<PathElem>,
    /// When the location is a list of objects, the field holding the name.
    #[serde(default)]
    pub field: Option<String>,
}

/// Document a [`KeyRef`] reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeySource {
    Config,
    Facts,
    Data,
}

/// One element of a path into a JSON document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PathElem {
    /// A template rendering one key (or a list index).
    Key(String),
    /// An expression evaluating to a list of keys, spliced in place.
    Splice { splice: String },
}

/// A value bound to a variable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum VarValue {
    /// Template, rendered to a string.
    Text(String),
    /// Expression, kept as its value (string, number, list…).
    Expr { expr: String },
}

/// How a rendered value is stored in the configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueKind {
    /// Integer if it parses as one, string otherwise.
    #[default]
    Auto,
    String,
    Int,
    Bool,
    /// Words (respecting double quotes) as a list of strings.
    List,
}

/// Enter a mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnterSpec {
    pub mode: String,
    /// Variables of the new mode frame (`vars.<name>`).
    #[serde(default)]
    pub vars: IndexMap<String, VarValue>,
}

/// Change the configuration model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutateSpec {
    pub path: Vec<PathElem>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub kind: ValueKind,
}

/// Set a frame or session variable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VarSpec {
    pub name: String,
    pub value: VarValue,
    /// Session-wide (`session.<name>`) instead of the current frame (`vars.<name>`).
    #[serde(default)]
    pub session: bool,
}

/// Terminal settings (`terminal length 0`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalAction {
    /// Page length template; `0` disables paging.
    #[serde(default)]
    pub length: Option<String>,
    #[serde(default)]
    pub width: Option<String>,
}

/// Prompt for a line of input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskSpec {
    pub prompt: String,
    /// Stored as `input.<var>` for the rest of the command.
    pub var: String,
    #[serde(default)]
    pub echo: bool,
}

/// Check a typed secret with the session's [`rsh_base::AuthPolicy`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSpec {
    /// Service name given to the policy, for example `cli-enable`.
    pub service: String,
    /// Template for the user name checked.
    pub username: String,
    /// `input.<secret_var>` holds the secret.
    pub secret_var: String,
    #[serde(default)]
    pub then: Vec<Action>,
    #[serde(default, rename = "else")]
    pub otherwise: Vec<Action>,
}

/// Conditional actions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IfSpec {
    /// Expression.
    pub cond: String,
    #[serde(default)]
    pub then: Vec<Action>,
    #[serde(default, rename = "else")]
    pub otherwise: Vec<Action>,
}

/// What a command does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Render a named template.
    Output(String),
    /// Render an inline template.
    Text(String),
    /// Push a mode.
    Enter(EnterSpec),
    /// Pop one mode (logout at the root, unless the mode says otherwise).
    Exit,
    /// Pop modes until this one is on top.
    PopTo(String),
    Logout,
    /// Set a value in the configuration model.
    Set(MutateSpec),
    /// Remove a value from the configuration model.
    Unset(MutateSpec),
    /// Append a value to a list in the configuration model.
    Append(MutateSpec),
    Var(VarSpec),
    Terminal(TerminalAction),
    Ask(AskSpec),
    Authenticate(AuthSpec),
    If(IfSpec),
    /// No captured answer: hand the command to the miss hook.
    Miss,
}

/// A loaded, validated dialect, shared by sessions.
#[derive(Debug)]
pub struct CompiledCli {
    pub dialect: CliDialect,
    pub templates: Templates,
    /// Per mode: own commands followed by included groups.
    pub mode_commands: HashMap<String, Vec<CommandNode>>,
    pub regexes: HashMap<String, Regex>,
}

const MAX_ACTION_DEPTH: usize = 16;

impl CliDialect {
    /// Parses a YAML dialect.
    pub fn from_yaml(src: &str) -> Result<Self, ClishellError> {
        // Externally tagged enums (actions) are written as one-key maps: `- ask: {…}`.
        serde_yaml_ng::with::singleton_map_recursive::deserialize(
            serde_yaml_ng::Deserializer::from_str(src),
        )
        .map_err(|e| ClishellError::Parse {
            what: "CLI dialect",
            detail: e.to_string(),
        })
    }

    /// Validates and compiles. `fuel` bounds each template render.
    pub fn compile(self, fuel: u64) -> Result<Arc<CompiledCli>, DialectError> {
        self.terminal.validate("terminal")?;
        let templates = Templates::new(&self.templates, &self.syntax, fuel, &self.locale)?;
        if !self.modes.contains_key(&self.initial_mode) {
            return Err(DialectError::new(
                "initial_mode",
                format!("unknown mode {:?}", self.initial_mode),
            ));
        }
        let mut v = Validator {
            d: &self,
            t: &templates,
            regexes: HashMap::new(),
        };
        v.inline(&self.errors.invalid_input, "errors.invalid_input")?;
        v.inline(&self.errors.ambiguous, "errors.ambiguous")?;
        v.inline(&self.errors.incomplete, "errors.incomplete")?;
        if let Some(t) = &self.errors.unknown_command {
            v.inline(t, "errors.unknown_command")?;
        }
        if let Some(t) = &self.errors.not_captured {
            v.inline(t, "errors.not_captured")?;
        }
        v.inline(&self.help.list, "help.list")?;
        v.inline(&self.help.partial, "help.partial")?;
        if let Some(t) = &self.help.no_match {
            v.inline(t, "help.no_match")?;
        }
        if let Some(t) = &self.completion.list {
            v.inline(t, "completion.list")?;
        }
        if let Some(t) = &self.banner {
            v.inline(t, "banner")?;
        }
        if let Some(t) = &self.logout_text {
            v.inline(t, "logout_text")?;
        }
        v.actions(&self.on_suspend, "on_suspend", 0)?;
        if let Some(f) = &self.filters {
            for (i, c) in f.commands.iter().enumerate() {
                if let Some(t) = &c.template {
                    v.inline(t, &format!("filters.commands[{i}].template"))?;
                }
            }
        }
        for (name, nodes) in &self.groups {
            v.nodes(nodes, &format!("groups.{name}"))?;
        }
        let mut mode_commands = HashMap::new();
        for (name, mode) in &self.modes {
            let loc = format!("modes.{name}");
            v.inline(&mode.prompt, &format!("{loc}.prompt"))?;
            v.nodes(&mode.commands, &format!("{loc}.commands"))?;
            let mut all = mode.commands.clone();
            for g in &mode.include {
                let group = self.groups.get(g).ok_or_else(|| {
                    DialectError::new(format!("{loc}.include"), format!("unknown group {g:?}"))
                })?;
                all.extend(group.iter().cloned());
            }
            mode_commands.insert(name.clone(), all);
        }
        let regexes = v.regexes;
        Ok(Arc::new(CompiledCli {
            dialect: self,
            templates,
            mode_commands,
            regexes,
        }))
    }
}

struct Validator<'a> {
    d: &'a CliDialect,
    t: &'a Templates,
    regexes: HashMap<String, Regex>,
}

impl Validator<'_> {
    fn inline(&self, src: &str, loc: &str) -> Result<(), DialectError> {
        self.t.check_inline(src, loc)
    }

    fn mode(&self, m: &str, loc: &str) -> Result<(), DialectError> {
        if self.d.modes.contains_key(m) {
            Ok(())
        } else {
            Err(DialectError::new(loc, format!("unknown mode {m:?}")))
        }
    }

    fn path(&self, p: &[PathElem], loc: &str) -> Result<(), DialectError> {
        if p.is_empty() {
            return Err(DialectError::new(loc, "empty path"));
        }
        for (i, e) in p.iter().enumerate() {
            match e {
                PathElem::Key(t) => self.inline(t, &format!("{loc}[{i}]"))?,
                PathElem::Splice { splice } => self.t.check_expr(splice, &format!("{loc}[{i}]"))?,
            }
        }
        Ok(())
    }

    fn var(&self, v: &VarValue, loc: &str) -> Result<(), DialectError> {
        match v {
            VarValue::Text(t) => self.inline(t, loc),
            VarValue::Expr { expr } => self.t.check_expr(expr, loc),
        }
    }

    fn nodes(&mut self, nodes: &[CommandNode], loc: &str) -> Result<(), DialectError> {
        for (i, n) in nodes.iter().enumerate() {
            let loc = format!("{loc}[{i}]");
            match (&n.kw, &n.arg) {
                (Some(k), None) => {
                    if k.is_empty() || k.chars().any(char::is_whitespace) {
                        return Err(DialectError::new(
                            &loc,
                            "keyword must be one non-empty word",
                        ));
                    }
                }
                (None, Some(a)) => match &a.kind {
                    ArgType::Regex { pattern } => {
                        let re = regex::RegexBuilder::new(&format!("^(?:{pattern})$"))
                            .size_limit(1 << 20)
                            .build()
                            .map_err(|e| DialectError::new(&loc, e.to_string()))?;
                        self.regexes.insert(pattern.clone(), re);
                    }
                    ArgType::Int { min, max } if min > max => {
                        return Err(DialectError::new(&loc, "min > max"));
                    }
                    ArgType::Keys { from }
                    | ArgType::Word {
                        complete: Some(from),
                    } => {
                        self.path(&from.path, &format!("{loc}.path"))?;
                    }
                    _ => {}
                },
                _ => {
                    return Err(DialectError::new(
                        &loc,
                        "a node needs exactly one of `kw` and `arg`",
                    ));
                }
            }
            if n.actions.is_none() && n.children.is_empty() {
                return Err(DialectError::new(
                    &loc,
                    "a leaf node needs `do` (use `do: [miss]` for an uncaptured command)",
                ));
            }
            if let Some(a) = &n.actions {
                self.actions(a, &format!("{loc}.do"), 0)?;
            }
            self.nodes(&n.children, &format!("{loc}.children"))?;
        }
        Ok(())
    }

    fn actions(&mut self, actions: &[Action], loc: &str, depth: usize) -> Result<(), DialectError> {
        if depth > MAX_ACTION_DEPTH {
            return Err(DialectError::new(loc, "actions nested too deeply"));
        }
        for (i, a) in actions.iter().enumerate() {
            let loc = format!("{loc}[{i}]");
            match a {
                Action::Output(name) => {
                    if !self.t.has(name) {
                        return Err(DialectError::new(
                            &loc,
                            format!("unknown template {name:?}"),
                        ));
                    }
                }
                Action::Text(t) => self.inline(t, &loc)?,
                Action::Enter(e) => {
                    self.mode(&e.mode, &loc)?;
                    for (k, v) in &e.vars {
                        self.var(v, &format!("{loc}.vars.{k}"))?;
                    }
                }
                Action::PopTo(m) => self.mode(m, &loc)?,
                Action::Set(m) | Action::Append(m) => {
                    self.path(&m.path, &format!("{loc}.path"))?;
                    match &m.value {
                        Some(v) => self.inline(v, &format!("{loc}.value"))?,
                        None => return Err(DialectError::new(&loc, "missing value")),
                    }
                }
                Action::Unset(m) => self.path(&m.path, &format!("{loc}.path"))?,
                Action::Var(v) => self.var(&v.value, &format!("{loc}.value"))?,
                Action::Terminal(t) => {
                    for s in [&t.length, &t.width].into_iter().flatten() {
                        self.inline(s, &loc)?;
                    }
                }
                Action::Ask(a) => self.inline(&a.prompt, &format!("{loc}.prompt"))?,
                Action::Authenticate(a) => {
                    self.inline(&a.username, &format!("{loc}.username"))?;
                    self.actions(&a.then, &format!("{loc}.then"), depth + 1)?;
                    self.actions(&a.otherwise, &format!("{loc}.else"), depth + 1)?;
                }
                Action::If(c) => {
                    self.t.check_expr(&c.cond, &format!("{loc}.cond"))?;
                    self.actions(&c.then, &format!("{loc}.then"), depth + 1)?;
                    self.actions(&c.otherwise, &format!("{loc}.else"), depth + 1)?;
                }
                Action::Exit | Action::Logout | Action::Miss => {}
            }
        }
        Ok(())
    }
}
