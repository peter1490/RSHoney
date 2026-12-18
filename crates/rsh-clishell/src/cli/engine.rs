//! The CLI engine: matches lines against the command tree and runs actions.

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use indexmap::IndexMap;
use minijinja::value::Value;
use rsh_base::{AuthDecision, BoxFuture, CapturedCredential, CapturedSecret};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use super::dialect::{
    Action, AmbiguousCompletion, ArgType, CaretRule, CommandNode, CompiledCli, ExitAtRoot,
    FilterOp, KeyRef, KeySource, MutateSpec, PathElem, ValueKind, VarValue,
};
use crate::engine::{Interaction, Response, SessionCtx, Stream};
use crate::event::{EngineKind, MissReason, ParsedLine, ShellEvent};
use crate::raw::RawText;
use crate::template::{RenderError, to_value};
use crate::term::{CompletionResult, LineAssist, TermSize};

/// What a CLI decoy's persona contributes: facts and the (per-actor) configuration model.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CliPersona {
    /// Persona facts (`facts.*` in templates): serial number, model, uptime origin…
    #[serde(default)]
    pub facts: Json,
    /// The device configuration as a JSON tree (`config.*`). Mutated per actor.
    #[serde(default)]
    pub config: Json,
}

#[derive(Clone, Debug)]
struct Frame {
    mode: String,
    vars: serde_json::Map<String, Json>,
}

/// One word of a CLI line.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Tok {
    text: String,
    /// Character offset of the first character.
    start: usize,
    /// Byte offset of the first character.
    byte_start: usize,
}

fn tokenize(line: &str, quotes: bool, max: usize) -> Vec<Tok> {
    let mut out = Vec::new();
    let mut chars = line.char_indices().enumerate().peekable();
    while let Some(&(ci, (bi, c))) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if out.len() >= max {
            break;
        }
        let mut text = String::new();
        let mut in_quote = false;
        while let Some(&(_, (_, c))) = chars.peek() {
            if quotes && c == '"' {
                in_quote = !in_quote;
                chars.next();
                continue;
            }
            if c.is_whitespace() && !in_quote {
                break;
            }
            text.push(c);
            chars.next();
        }
        out.push(Tok {
            text,
            start: ci,
            byte_start: bi,
        });
    }
    out
}

fn eq_ci(a: &str, b: &str, cs: bool) -> bool {
    if cs {
        a == b
    } else {
        a.eq_ignore_ascii_case(b)
    }
}

fn prefix_ci(full: &str, prefix: &str, cs: bool) -> bool {
    if cs {
        full.starts_with(prefix)
    } else {
        full.len() >= prefix.len()
            && full
                .get(..prefix.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
    }
}

fn common_prefix_len(a: &str, b: &str, cs: bool) -> usize {
    a.chars()
        .zip(b.chars())
        .take_while(|(x, y)| {
            if cs {
                x == y
            } else {
                x.eq_ignore_ascii_case(y)
            }
        })
        .count()
}

/// Result of matching one word at one level of the tree.
enum Step<'n> {
    One(&'n CommandNode, String),
    Many(Vec<String>),
    None { matched: usize },
}

/// Result of walking a whole line.
enum Walk<'n> {
    Done {
        last: Option<&'n CommandNode>,
        keywords: Vec<String>,
        args: IndexMap<String, String>,
        /// The last node consumed the rest of the line.
        rest_consumed: bool,
    },
    Invalid {
        idx: usize,
        column: usize,
    },
    Ambiguous {
        idx: usize,
        column: usize,
        candidates: Vec<String>,
    },
}

#[derive(Default)]
struct Run {
    resp: Response,
    args: IndexMap<String, String>,
    input: serde_json::Map<String, Json>,
    input_raw: HashMap<String, Vec<u8>>,
    keywords: Vec<String>,
    line: String,
    stop: bool,
}

/// The network-OS CLI emulator for one session.
pub struct CliEngine {
    d: Arc<CompiledCli>,
    ctx: Arc<SessionCtx>,
    stack: Vec<Frame>,
    facts: Json,
    config: Json,
    config_bytes: usize,
    config_v: Option<Value>,
    facts_v: Value,
    data_v: Value,
    session_vars: serde_json::Map<String, Json>,
    size: TermSize,
    page_len: Option<u16>,
}

impl std::fmt::Debug for CliEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliEngine")
            .field("dialect", &self.d.dialect.name)
            .field("mode", &self.mode())
            .finish()
    }
}

impl CliEngine {
    /// An engine for one session.
    pub fn new(
        d: Arc<CompiledCli>,
        persona: CliPersona,
        ctx: Arc<SessionCtx>,
        size: TermSize,
    ) -> Self {
        let initial = d.dialect.initial_mode.clone();
        let config_bytes = serde_json::to_vec(&persona.config).map_or(0, |v| v.len());
        let facts_v = to_value(&persona.facts);
        let data_v = to_value(&d.dialect.data);
        Self {
            d,
            ctx,
            stack: vec![Frame {
                mode: initial,
                vars: serde_json::Map::new(),
            }],
            facts: persona.facts,
            config: persona.config,
            config_bytes,
            config_v: None,
            facts_v,
            data_v,
            session_vars: serde_json::Map::new(),
            size,
            page_len: None,
        }
    }

    /// Current mode name.
    pub fn mode(&self) -> &str {
        self.stack.last().map_or("", |f| f.mode.as_str())
    }

    /// Mode stack depth.
    pub fn depth(&self) -> usize {
        self.stack.len()
    }

    /// The configuration model as mutated by this session.
    pub fn config(&self) -> &Json {
        &self.config
    }

    /// Persona facts.
    pub fn facts(&self) -> &Json {
        &self.facts
    }

    /// Dialect name.
    pub fn dialect_name(&self) -> &str {
        &self.d.dialect.name
    }

    /// Terminal size changed.
    pub fn set_size(&mut self, size: TermSize) {
        self.size = size;
    }

    /// Rows per page, or `None` when paging is off for this session.
    pub fn page_rows(&self) -> Option<u16> {
        match self.page_len {
            Some(0) => None,
            Some(n) => Some(
                n.saturating_add(
                    self.d
                        .dialect
                        .terminal
                        .pager
                        .as_ref()
                        .map_or(0, |p| p.reserve_rows),
                ),
            ),
            None => Some(self.size.rows),
        }
    }

    fn config_value(&self) -> Value {
        match &self.config_v {
            Some(v) => v.clone(),
            None => to_value(&self.config),
        }
    }

    fn merged_vars(&self) -> serde_json::Map<String, Json> {
        let mut m = serde_json::Map::new();
        for f in &self.stack {
            for (k, v) in &f.vars {
                m.insert(k.clone(), v.clone());
            }
        }
        m
    }

    fn context(&self, extra: BTreeMap<&'static str, Value>) -> Value {
        let mut m = self.ctx.base_context();
        m.insert("facts", self.facts_v.clone());
        m.insert("config", self.config_value());
        m.insert("data", self.data_v.clone());
        m.insert("mode", Value::from(self.mode().to_owned()));
        m.insert("depth", Value::from(self.stack.len()));
        m.insert("vars", to_value(&self.merged_vars()));
        m.insert("session", to_value(&self.session_vars));
        m.insert(
            "term",
            to_value(&serde_json::json!({
                "cols": self.size.cols,
                "rows": self.size.rows,
                "length": self.page_len,
            })),
        );
        m.extend(extra);
        Value::from(m)
    }

    fn refresh_config_cache(&mut self) {
        if self.config_v.is_none() {
            self.config_v = Some(to_value(&self.config));
        }
    }

    /// The prompt of the current mode.
    pub fn prompt(&mut self) -> String {
        self.refresh_config_cache();
        let src = self
            .d
            .dialect
            .modes
            .get(self.mode())
            .map(|m| m.prompt.clone())
            .unwrap_or_default();
        let ctx = self.context(BTreeMap::new());
        match self.d.templates.render_inline(&src, &ctx) {
            Ok(p) => p,
            Err(e) => {
                self.ctx.render_anomaly(&e.to_string());
                String::new()
            }
        }
    }

    fn prompt_ro(&self) -> String {
        let src = self
            .d
            .dialect
            .modes
            .get(self.mode())
            .map(|m| m.prompt.as_str())
            .unwrap_or_default();
        let ctx = self.context(BTreeMap::new());
        self.d
            .templates
            .render_inline(src, &ctx)
            .unwrap_or_default()
    }

    /// Text printed after login.
    pub fn banner(&mut self) -> Option<String> {
        let src = self.d.dialect.banner.clone()?;
        self.refresh_config_cache();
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

    fn commands(&self) -> &[CommandNode] {
        self.d
            .mode_commands
            .get(self.mode())
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    // -----------------------------------------------------------------------------------
    // Matching
    // -----------------------------------------------------------------------------------

    fn resolve_path(&self, path: &[PathElem], ctx: &Value) -> Result<Vec<String>, RenderError> {
        let mut out = Vec::new();
        for e in path {
            match e {
                PathElem::Key(t) => out.push(self.d.templates.render_inline(t, ctx)?),
                PathElem::Splice { splice } => {
                    let v = self
                        .d
                        .templates
                        .render_inline(&format!("{{{{ ({splice}) | tojson }}}}"), ctx)?;
                    match serde_json::from_str::<Json>(&v) {
                        Ok(Json::Array(items)) => {
                            for i in items {
                                out.push(json_key(&i));
                            }
                        }
                        Ok(Json::Null) => {}
                        Ok(other) => out.push(json_key(&other)),
                        Err(e) => {
                            return Err(RenderError {
                                template: splice.clone(),
                                detail: e.to_string(),
                            });
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    fn keys_of(&self, r: &KeyRef, ctx: &Value) -> Vec<String> {
        let Ok(path) = self.resolve_path(&r.path, ctx) else {
            return Vec::new();
        };
        let root = match r.source {
            KeySource::Config => &self.config,
            KeySource::Facts => &self.facts,
            KeySource::Data => &self.d.dialect.data,
        };
        let Some(node) = json_get(root, &path) else {
            return Vec::new();
        };
        match node {
            Json::Object(m) => m.keys().cloned().collect(),
            Json::Array(items) => items
                .iter()
                .filter_map(|i| match (&r.field, i) {
                    (Some(f), Json::Object(o)) => o.get(f).map(json_key),
                    (None, other) => Some(json_key(other)),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    fn arg_accepts(&self, kind: &ArgType, word: &str, ctx: &Value) -> Option<String> {
        let cs = self.d.dialect.matching.case_sensitive;
        let ok = match kind {
            ArgType::Word { .. } | ArgType::Line => true,
            ArgType::Int { min, max } => word.parse::<i64>().is_ok_and(|v| v >= *min && v <= *max),
            ArgType::Ipv4 => word.parse::<Ipv4Addr>().is_ok(),
            ArgType::Ipv4Prefix => word.split_once('/').is_some_and(|(a, p)| {
                a.parse::<Ipv4Addr>().is_ok() && p.parse::<u8>().is_ok_and(|p| p <= 32)
            }),
            ArgType::Ipv6 => word.parse::<Ipv6Addr>().is_ok(),
            ArgType::Mac => is_mac(word),
            ArgType::Choice { values } => {
                let exact = values.iter().find(|v| eq_ci(v, word, cs));
                if let Some(v) = exact {
                    return Some(v.clone());
                }
                let m: Vec<&String> = values.iter().filter(|v| prefix_ci(v, word, cs)).collect();
                return match m.as_slice() {
                    [one] if self.d.dialect.matching.abbreviate => Some((*one).clone()),
                    _ => None,
                };
            }
            ArgType::Keys { from } => {
                return self
                    .keys_of(from, ctx)
                    .into_iter()
                    .find(|k| eq_ci(k, word, cs));
            }
            ArgType::Regex { pattern } => self
                .d
                .regexes
                .get(pattern)
                .is_some_and(|re| re.is_match(word)),
        };
        ok.then(|| word.to_owned())
    }

    fn match_word<'n>(&self, level: &'n [CommandNode], word: &str, ctx: &Value) -> Step<'n> {
        let m = &self.d.dialect.matching;
        let cs = m.case_sensitive;
        let mut cands: Vec<&'n CommandNode> = Vec::new();
        for n in level {
            if let Some(k) = &n.kw {
                if eq_ci(k, word, cs) {
                    return Step::One(n, k.clone());
                }
                if prefix_ci(k, word, cs) {
                    cands.push(n);
                }
            }
        }
        let visible: Vec<&&CommandNode> = cands.iter().filter(|n| !n.hidden).collect();
        if m.abbreviate {
            let pick = match (cands.as_slice(), visible.as_slice()) {
                ([one], _) => Some(*one),
                (_, [one]) => Some(**one),
                _ => None,
            };
            if let Some(n) = pick {
                let min = n.min_abbrev.unwrap_or(1);
                if word.chars().count() >= min {
                    return Step::One(n, n.kw.clone().unwrap_or_default());
                }
            } else if visible.len() > 1 {
                return Step::Many(visible.iter().filter_map(|n| n.kw.clone()).collect());
            }
        }
        for n in level {
            if let Some(a) = &n.arg
                && let Some(v) = self.arg_accepts(&a.kind, word, ctx)
            {
                return Step::One(n, v);
            }
        }
        let matched = level
            .iter()
            .filter_map(|n| n.kw.as_deref())
            .map(|k| common_prefix_len(k, word, cs))
            .max()
            .unwrap_or(0);
        Step::None { matched }
    }

    fn walk<'n>(
        &self,
        level0: &'n [CommandNode],
        line: &str,
        toks: &[Tok],
        ctx: &Value,
    ) -> Walk<'n> {
        let mut level = level0;
        let mut last = None;
        let mut keywords = Vec::new();
        let mut args = IndexMap::new();
        for (idx, t) in toks.iter().enumerate() {
            match self.match_word(level, &t.text, ctx) {
                Step::One(node, value) => {
                    if let Some(a) = &node.arg {
                        let value = if matches!(a.kind, ArgType::Line) {
                            line.get(t.byte_start..)
                                .unwrap_or_default()
                                .trim_end()
                                .to_owned()
                        } else {
                            value
                        };
                        keywords.push(format!("<{}>", a.name));
                        args.insert(a.name.clone(), value);
                        if matches!(a.kind, ArgType::Line) {
                            return Walk::Done {
                                last: Some(node),
                                keywords,
                                args,
                                rest_consumed: true,
                            };
                        }
                    } else {
                        keywords.push(value);
                    }
                    last = Some(node);
                    level = &node.children;
                }
                Step::Many(candidates) => {
                    return Walk::Ambiguous {
                        idx,
                        column: t.start,
                        candidates,
                    };
                }
                Step::None { matched } => {
                    let column = match self.d.dialect.matching.caret {
                        CaretRule::TokenStart => t.start,
                        CaretRule::Divergence => t.start + matched,
                    };
                    return Walk::Invalid { idx, column };
                }
            }
        }
        Walk::Done {
            last,
            keywords,
            args,
            rest_consumed: false,
        }
    }

    fn render_error(
        &self,
        src: &str,
        line: &str,
        token: &str,
        column: usize,
        candidates: &[String],
    ) -> String {
        let prompt = self.prompt_ro();
        let prompt_last = prompt.rsplit('\n').next().unwrap_or_default();
        let prompt_width = prompt_last.chars().count();
        let mut extra = BTreeMap::new();
        extra.insert("line", Value::from(line.to_owned()));
        extra.insert("token", Value::from(token.to_owned()));
        extra.insert("column", Value::from(column));
        extra.insert("prompt", Value::from(prompt_last.to_owned()));
        extra.insert("prompt_width", Value::from(prompt_width));
        extra.insert("marker", Value::from(prompt_width.saturating_add(column)));
        extra.insert("candidates", to_value(&candidates));
        let ctx = self.context(extra);
        match self.d.templates.render_inline(src, &ctx) {
            Ok(s) => s,
            Err(e) => {
                self.ctx.render_anomaly(&e.to_string());
                String::new()
            }
        }
    }

    fn invalid_text(&self, line: &str, toks: &[Tok], idx: usize, column: usize) -> String {
        let e = &self.d.dialect.errors;
        let src = match (&e.unknown_command, idx) {
            (Some(u), 0) => u.as_str(),
            _ => e.invalid_input.as_str(),
        };
        let token = toks.get(idx).map_or("", |t| t.text.as_str());
        self.render_error(src, line, token, column, &[])
    }

    // -----------------------------------------------------------------------------------
    // Help and completion
    // -----------------------------------------------------------------------------------

    fn help_impl(&self, before: &str) -> Option<String> {
        let d = &self.d.dialect;
        let cs = d.matching.case_sensitive;
        let ctx = self.context(BTreeMap::new());
        let after_space = before.is_empty() || before.ends_with(char::is_whitespace);
        let mut toks = tokenize(before, d.matching.quotes, self.ctx.limits.max_tokens);
        let partial = if after_space { None } else { toks.pop() };
        let (level, last, rest_consumed) = match self.walk(self.commands(), before, &toks, &ctx) {
            Walk::Done {
                last,
                rest_consumed,
                ..
            } => (
                last.map_or(self.commands(), |n| n.children.as_slice()),
                last,
                rest_consumed,
            ),
            Walk::Invalid { idx, column } => {
                return Some(self.invalid_text(before, &toks, idx, column));
            }
            Walk::Ambiguous {
                idx,
                column,
                candidates,
            } => {
                let token = toks.get(idx).map_or("", |t| t.text.as_str());
                return Some(self.render_error(
                    &d.errors.ambiguous,
                    before,
                    token,
                    column,
                    &candidates,
                ));
            }
        };
        let mut items: Vec<(String, String)> = Vec::new();
        if let Some(p) = &partial {
            for n in level.iter().filter(|n| !n.hidden) {
                if let Some(k) = &n.kw
                    && prefix_ci(k, &p.text, cs)
                {
                    items.push((k.clone(), n.help.clone()));
                }
            }
            if items.is_empty() {
                let src = d
                    .help
                    .no_match
                    .as_deref()
                    .unwrap_or(&d.errors.invalid_input);
                return Some(self.render_error(src, before, &p.text, p.start, &[]));
            }
        } else if !rest_consumed {
            for n in level.iter().filter(|n| !n.hidden) {
                match (&n.kw, &n.arg) {
                    (Some(k), _) => items.push((k.clone(), n.help.clone())),
                    (None, Some(a)) => match &a.kind {
                        ArgType::Choice { values } if a.label.is_none() => {
                            for v in values {
                                items.push((v.clone(), n.help.clone()));
                            }
                        }
                        _ => items.push((
                            a.label.clone().unwrap_or_else(|| a.name.clone()),
                            n.help.clone(),
                        )),
                    },
                    (None, None) => {}
                }
            }
        }
        if d.help.sort {
            items.sort_by(|a, b| a.0.cmp(&b.0));
        }
        if partial.is_none()
            && let (Some(label), Some(node)) = (&d.help.cr_label, last)
            && node.actions.is_some()
        {
            let cr = (label.clone(), d.help.cr_help.clone());
            if d.help.cr_first {
                items.insert(0, cr);
            } else {
                items.push(cr);
            }
        }
        let width = items.iter().map(|i| i.0.chars().count()).max().unwrap_or(0);
        let mut extra = BTreeMap::new();
        extra.insert(
            "items",
            to_value(
                &items
                    .iter()
                    .map(|(n, h)| serde_json::json!({"name": n, "help": h}))
                    .collect::<Vec<_>>(),
            ),
        );
        extra.insert("width", Value::from(width));
        extra.insert("line", Value::from(before.to_owned()));
        extra.insert(
            "partial",
            Value::from(partial.as_ref().map(|p| p.text.clone()).unwrap_or_default()),
        );
        let ctx = self.context(extra);
        let src = if partial.is_some() {
            &d.help.partial
        } else {
            &d.help.list
        };
        match self.d.templates.render_inline(src, &ctx) {
            Ok(s) => Some(s),
            Err(e) => {
                self.ctx.render_anomaly(&e.to_string());
                None
            }
        }
    }

    fn complete_impl(&self, before: &str) -> CompletionResult {
        let d = &self.d.dialect;
        let cs = d.matching.case_sensitive;
        let bell = CompletionResult {
            bell: d.completion.bell_on_none,
            ..Default::default()
        };
        if before.is_empty() || before.ends_with(char::is_whitespace) {
            return bell;
        }
        let ctx = self.context(BTreeMap::new());
        let mut toks = tokenize(before, d.matching.quotes, self.ctx.limits.max_tokens);
        let Some(partial) = toks.pop() else {
            return bell;
        };
        let level = match self.walk(self.commands(), before, &toks, &ctx) {
            Walk::Done {
                last,
                rest_consumed: false,
                ..
            } => last.map_or(self.commands(), |n| n.children.as_slice()),
            _ => return bell,
        };
        let mut cands: Vec<String> = Vec::new();
        for n in level.iter().filter(|n| !n.hidden) {
            if let Some(k) = &n.kw {
                cands.push(k.clone());
            } else if let Some(a) = &n.arg {
                match &a.kind {
                    ArgType::Choice { values } => cands.extend(values.iter().cloned()),
                    ArgType::Keys { from }
                    | ArgType::Word {
                        complete: Some(from),
                    } => cands.extend(self.keys_of(from, &ctx)),
                    _ => {}
                }
            }
        }
        cands.retain(|c| prefix_ci(c, &partial.text, cs));
        cands.dedup();
        let plen = partial.text.chars().count();
        match cands.as_slice() {
            [] => bell,
            [one] => {
                if eq_ci(one, &partial.text, cs) && !d.completion.append_space {
                    return CompletionResult::default();
                }
                let mut insert: String = one.chars().skip(plen).collect();
                if d.completion.append_space {
                    insert.push(' ');
                }
                CompletionResult {
                    insert: insert.into_bytes(),
                    ..Default::default()
                }
            }
            many => {
                let first = many.first().map(String::as_str).unwrap_or_default();
                let common = many
                    .iter()
                    .map(|c| common_prefix_len(first, c, cs))
                    .min()
                    .unwrap_or(0);
                if common > plen {
                    let insert: String = first.chars().skip(plen).take(common - plen).collect();
                    return CompletionResult {
                        insert: insert.into_bytes(),
                        ..Default::default()
                    };
                }
                match d.completion.on_ambiguous {
                    AmbiguousCompletion::Nothing => CompletionResult::default(),
                    AmbiguousCompletion::Bell => CompletionResult {
                        bell: true,
                        ..Default::default()
                    },
                    AmbiguousCompletion::List => {
                        let Some(src) = &d.completion.list else {
                            return CompletionResult::default();
                        };
                        let width = many.iter().map(|c| c.chars().count()).max().unwrap_or(0);
                        let mut extra = BTreeMap::new();
                        extra.insert(
                            "items",
                            to_value(
                                &many
                                    .iter()
                                    .map(|n| serde_json::json!({"name": n}))
                                    .collect::<Vec<_>>(),
                            ),
                        );
                        extra.insert("width", Value::from(width));
                        let ctx = self.context(extra);
                        CompletionResult {
                            listing: self
                                .d
                                .templates
                                .render_inline(src, &ctx)
                                .ok()
                                .map(String::into_bytes),
                            ..Default::default()
                        }
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------------------------
    // Execution
    // -----------------------------------------------------------------------------------

    fn emit_line(&self, seq: u64, raw: &[u8], parsed: ParsedLine) {
        self.ctx.emit(ShellEvent::CommandLine {
            seq,
            raw: RawText::from_bytes(raw),
            parsed,
            context: self.mode().to_owned(),
        });
    }

    fn parsed(
        &self,
        keywords: &[String],
        args: &IndexMap<String, String>,
        status: &str,
    ) -> ParsedLine {
        ParsedLine::Cli {
            mode: self.mode().to_owned(),
            path: keywords.to_vec(),
            args: args.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            status: status.to_owned(),
        }
    }

    async fn push_miss(
        &self,
        run: &mut Run,
        raw: &[u8],
        words: Vec<String>,
        reason: MissReason,
        default_text: String,
    ) {
        let mc = self.ctx.miss_context(
            EngineKind::Cli,
            &self.d.dialect.name,
            self.mode(),
            raw,
            words,
            reason,
            default_text,
        );
        let a = self.ctx.miss(mc).await;
        let max = self.ctx.limits.max_output_bytes;
        run.resp.push(Stream::Stdout, &a.bytes, 0, max);
        run.resp.degrade_to(a.source);
    }

    /// Answers one command line. `seq` is the line's sequence number.
    pub async fn execute(&mut self, raw: &[u8], io: &mut dyn Interaction) -> Response {
        let seq = self.ctx.seq();
        self.refresh_config_cache();
        let d = self.d.clone();
        let line = String::from_utf8_lossy(raw).into_owned();
        let trimmed = line.trim_start();
        if d.dialect
            .comment_prefixes
            .iter()
            .any(|p| !p.is_empty() && trimmed.starts_with(p.as_str()))
        {
            self.emit_line(seq, raw, self.parsed(&[], &IndexMap::new(), "comment"));
            return Response::default();
        }
        let mut toks = tokenize(&line, d.dialect.matching.quotes, self.ctx.limits.max_tokens);
        // Split off an output filter.
        let mut filter: Option<(FilterOp, Option<String>, String)> = None;
        if let Some(fs) = &d.dialect.filters
            && let Some(pos) = toks.iter().position(|t| t.text == fs.separator)
        {
            let ftoks = toks.split_off(pos);
            let kw = ftoks.get(1).map(|t| t.text.clone()).unwrap_or_default();
            let cs = d.dialect.matching.case_sensitive;
            let m: Vec<_> = fs
                .commands
                .iter()
                .filter(|c| prefix_ci(&c.kw, &kw, cs))
                .collect();
            let exact = fs.commands.iter().find(|c| eq_ci(&c.kw, &kw, cs));
            let chosen = exact.or(match m.as_slice() {
                [one] if !kw.is_empty() => Some(*one),
                _ => None,
            });
            let pattern = ftoks
                .get(2)
                .and_then(|t| line.get(t.byte_start..))
                .unwrap_or_default()
                .trim_end()
                .to_owned();
            match chosen {
                Some(c) if !pattern.is_empty() || c.op == FilterOp::Count => {
                    filter = Some((c.op, c.template.clone(), pattern));
                }
                _ => {
                    let (idx, column) = match ftoks.get(1) {
                        Some(t) if chosen.is_none() => (pos + 1, t.start),
                        _ => (pos, ftoks.first().map_or(0, |t| t.start)),
                    };
                    let mut all = toks.clone();
                    all.extend(ftoks);
                    let src = if chosen.is_some() {
                        &d.dialect.errors.incomplete
                    } else {
                        &d.dialect.errors.invalid_input
                    };
                    let token = all.get(idx).map_or("", |t| t.text.as_str());
                    let text = self.render_error(src, &line, token, column, &[]);
                    self.emit_line(seq, raw, self.parsed(&[], &IndexMap::new(), "invalid"));
                    let mut resp = Response::default();
                    resp.push(
                        Stream::Stdout,
                        text.as_bytes(),
                        0,
                        self.ctx.limits.max_output_bytes,
                    );
                    return resp;
                }
            }
        }
        if toks.is_empty() {
            self.emit_line(seq, raw, self.parsed(&[], &IndexMap::new(), "empty"));
            return Response::default();
        }
        let ctx = self.context(BTreeMap::new());
        let commands = d
            .mode_commands
            .get(self.mode())
            .map(Vec::as_slice)
            .unwrap_or_default();
        let walk = self.walk(commands, &line, &toks, &ctx);
        let max = self.ctx.limits.max_output_bytes;
        let words: Vec<String> = toks.iter().map(|t| t.text.clone()).collect();
        match walk {
            Walk::Invalid { idx, column } => {
                self.emit_line(seq, raw, self.parsed(&[], &IndexMap::new(), "invalid"));
                let text = self.invalid_text(&line, &toks, idx, column);
                let mut run = Run::default();
                if d.dialect.matching.tree_complete {
                    run.resp.push(Stream::Stdout, text.as_bytes(), 0, max);
                } else {
                    self.push_miss(&mut run, raw, words, MissReason::UnknownCommand, text)
                        .await;
                }
                run.resp
            }
            Walk::Ambiguous {
                idx,
                column,
                candidates,
            } => {
                self.emit_line(seq, raw, self.parsed(&[], &IndexMap::new(), "ambiguous"));
                let token = toks.get(idx).map_or("", |t| t.text.as_str());
                let text = self.render_error(
                    &d.dialect.errors.ambiguous,
                    &line,
                    token,
                    column,
                    &candidates,
                );
                let mut resp = Response::default();
                resp.push(Stream::Stdout, text.as_bytes(), 0, max);
                resp
            }
            Walk::Done {
                last,
                keywords,
                args,
                ..
            } => {
                let node = match last {
                    Some(n) if n.actions.is_some() => n,
                    _ => {
                        self.emit_line(seq, raw, self.parsed(&keywords, &args, "incomplete"));
                        let column = line.trim_end().chars().count();
                        let text =
                            self.render_error(&d.dialect.errors.incomplete, &line, "", column, &[]);
                        let mut resp = Response::default();
                        resp.push(Stream::Stdout, text.as_bytes(), 0, max);
                        return resp;
                    }
                };
                self.emit_line(seq, raw, self.parsed(&keywords, &args, "ok"));
                let mut run = Run {
                    args,
                    keywords,
                    line: line.clone(),
                    ..Default::default()
                };
                run.resp.paged = node.paged.unwrap_or(d.dialect.paged_by_default);
                let actions = node.actions.as_deref().unwrap_or_default();
                self.run_actions(&d, actions, &mut run, io, raw).await;
                self.ctx.flush_honeytokens();
                let mut resp = run.resp;
                if let Some((op, template, pattern)) = filter {
                    resp = self.apply_filter(resp, op, template.as_deref(), &pattern);
                }
                if let Some(t) = node.timing {
                    let delay = t.draw(self.ctx.env.as_ref(), self.ctx.limits.max_delay_ms);
                    match resp.chunks.first_mut() {
                        Some(c) => c.delay_ms = c.delay_ms.saturating_add(delay),
                        None => {
                            resp.push(Stream::Stdout, b"", delay, max);
                        }
                    }
                }
                resp
            }
        }
    }

    /// Runs the dialect's suspend-key actions.
    pub async fn suspend(&mut self, io: &mut dyn Interaction) -> Response {
        let d = self.d.clone();
        let mut run = Run::default();
        self.run_actions(&d, &d.dialect.on_suspend, &mut run, io, b"")
            .await;
        run.resp
    }

    fn apply_filter(
        &self,
        mut resp: Response,
        op: FilterOp,
        template: Option<&str>,
        pattern: &str,
    ) -> Response {
        let text = String::from_utf8_lossy(&resp.stdout()).into_owned();
        let re = regex::RegexBuilder::new(pattern)
            .size_limit(1 << 20)
            .build()
            .ok();
        let matches = |l: &str| match &re {
            Some(r) => r.is_match(l),
            None => l.contains(pattern),
        };
        let mut out = String::new();
        match op {
            FilterOp::Include | FilterOp::Exclude => {
                for l in text.split_inclusive('\n') {
                    if matches(l.trim_end_matches('\n')) == (op == FilterOp::Include) {
                        out.push_str(l);
                    }
                }
            }
            FilterOp::Begin => {
                let mut on = false;
                for l in text.split_inclusive('\n') {
                    on = on || matches(l.trim_end_matches('\n'));
                    if on {
                        out.push_str(l);
                    }
                }
            }
            FilterOp::Count => {
                let n = text
                    .lines()
                    .filter(|l| pattern.is_empty() || matches(l))
                    .count();
                let mut extra = BTreeMap::new();
                extra.insert("count", Value::from(n));
                let ctx = self.context(extra);
                out = template
                    .and_then(|t| self.d.templates.render_inline(t, &ctx).ok())
                    .unwrap_or_default();
            }
        }
        let delay = resp.chunks.first().map_or(0, |c| c.delay_ms);
        let stderr = resp.stderr();
        let mut new = Response::default();
        new.source = resp.source;
        new.paged = resp.paged;
        new.logout = resp.logout;
        new.exit_status = resp.exit_status;
        let max = self.ctx.limits.max_output_bytes;
        new.push(Stream::Stdout, out.as_bytes(), delay, max);
        if !stderr.is_empty() {
            new.push(Stream::Stderr, &stderr, 0, max);
        }
        resp.chunks.clear();
        new
    }

    fn action_context(&self, run: &Run) -> Value {
        let mut extra = BTreeMap::new();
        extra.insert("args", to_value(&run.args));
        extra.insert("input", to_value(&run.input));
        extra.insert("line", Value::from(run.line.clone()));
        extra.insert("path", to_value(&run.keywords));
        self.context(extra)
    }

    fn eval_var(&self, v: &VarValue, ctx: &Value) -> Result<Json, RenderError> {
        match v {
            VarValue::Text(t) => Ok(Json::String(self.d.templates.render_inline(t, ctx)?)),
            VarValue::Expr { expr } => {
                let s = self
                    .d
                    .templates
                    .render_inline(&format!("{{{{ ({expr}) | tojson }}}}"), ctx)?;
                serde_json::from_str(&s).map_err(|e| RenderError {
                    template: expr.clone(),
                    detail: e.to_string(),
                })
            }
        }
    }

    fn push_mode(&mut self, mode: &str, vars: serde_json::Map<String, Json>) {
        let from = self.mode().to_owned();
        self.stack.push(Frame {
            mode: mode.to_owned(),
            vars,
        });
        self.ctx.emit(ShellEvent::ModeChanged {
            from,
            to: mode.to_owned(),
            depth: self.stack.len(),
        });
    }

    fn pop_mode(&mut self) {
        if self.stack.len() > 1 {
            let from = self.mode().to_owned();
            self.stack.pop();
            self.ctx.emit(ShellEvent::ModeChanged {
                from,
                to: self.mode().to_owned(),
                depth: self.stack.len(),
            });
        }
    }

    fn mutate(&mut self, op: &str, m: &MutateSpec, ctx: &Value) -> Result<(), RenderError> {
        let path = self.resolve_path(&m.path, ctx)?;
        let value = match &m.value {
            Some(t) => Some(convert(&self.d.templates.render_inline(t, ctx)?, m.kind)),
            None => None,
        };
        let added = path.iter().map(String::len).sum::<usize>()
            + value
                .as_ref()
                .map_or(0, |v| serde_json::to_vec(v).map_or(0, |b| b.len()));
        if op != "unset"
            && self.config_bytes.saturating_add(added) > self.ctx.limits.max_config_bytes
        {
            self.ctx.emit(ShellEvent::Anomaly {
                kind: "config_limit".to_owned(),
                detail: format!("refused {op} at {path:?}"),
            });
            return Ok(());
        }
        let old = match (op, value.clone()) {
            ("set", Some(v)) => json_set(&mut self.config, &path, v),
            ("append", Some(v)) => json_append(&mut self.config, &path, v),
            ("unset", _) => json_unset(&mut self.config, &path),
            _ => None,
        };
        if op != "unset" {
            self.config_bytes = self.config_bytes.saturating_add(added);
        }
        self.config_v = None;
        self.ctx.emit(ShellEvent::ConfigChanged {
            path,
            op: op.to_owned(),
            old,
            new: value,
        });
        Ok(())
    }

    fn not_captured_text(&self, line: &str, toks_first: &str) -> String {
        let e = &self.d.dialect.errors;
        let src = e
            .not_captured
            .as_deref()
            .or(e.unknown_command.as_deref())
            .unwrap_or(&e.invalid_input);
        self.render_error(src, line, toks_first, 0, &[])
    }

    fn run_actions<'a>(
        &'a mut self,
        d: &'a CompiledCli,
        actions: &'a [Action],
        run: &'a mut Run,
        io: &'a mut dyn Interaction,
        raw: &'a [u8],
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let max = self.ctx.limits.max_output_bytes;
            for a in actions {
                if run.stop {
                    break;
                }
                let ctx = self.action_context(run);
                let res: Result<(), RenderError> = match a {
                    Action::Output(name) => d.templates.render_named(name, &ctx).map(|s| {
                        run.resp.push(Stream::Stdout, s.as_bytes(), 0, max);
                    }),
                    Action::Text(t) => d.templates.render_inline(t, &ctx).map(|s| {
                        run.resp.push(Stream::Stdout, s.as_bytes(), 0, max);
                    }),
                    Action::Enter(e) => {
                        let mut vars = serde_json::Map::new();
                        let mut r = Ok(());
                        for (k, v) in &e.vars {
                            match self.eval_var(v, &ctx) {
                                Ok(j) => {
                                    vars.insert(k.clone(), j);
                                }
                                Err(err) => {
                                    r = Err(err);
                                    break;
                                }
                            }
                        }
                        if r.is_ok() {
                            self.push_mode(&e.mode, vars);
                        }
                        r
                    }
                    Action::Exit => {
                        if self.stack.len() > 1 {
                            self.pop_mode();
                        } else {
                            let at_root = d
                                .dialect
                                .modes
                                .get(self.mode())
                                .map_or(ExitAtRoot::Logout, |m| m.exit_at_root);
                            if at_root == ExitAtRoot::Logout {
                                run.resp.logout = true;
                                run.stop = true;
                            }
                        }
                        Ok(())
                    }
                    Action::PopTo(m) => {
                        if self.stack.iter().any(|f| &f.mode == m) {
                            while self.mode() != m && self.stack.len() > 1 {
                                self.pop_mode();
                            }
                        }
                        Ok(())
                    }
                    Action::Logout => {
                        run.resp.logout = true;
                        run.stop = true;
                        Ok(())
                    }
                    Action::Set(m) => self.mutate("set", m, &ctx),
                    Action::Append(m) => self.mutate("append", m, &ctx),
                    Action::Unset(m) => self.mutate("unset", m, &ctx),
                    Action::Var(v) => self.eval_var(&v.value, &ctx).map(|j| {
                        if v.session {
                            self.session_vars.insert(v.name.clone(), j);
                        } else if let Some(f) = self.stack.last_mut() {
                            f.vars.insert(v.name.clone(), j);
                        }
                    }),
                    Action::Terminal(t) => {
                        let mut r = Ok(());
                        if let Some(l) = &t.length {
                            match d.templates.render_inline(l, &ctx) {
                                Ok(s) => {
                                    if let Ok(n) = s.trim().parse::<u16>() {
                                        self.page_len = Some(n);
                                    }
                                }
                                Err(e) => r = Err(e),
                            }
                        }
                        if let Some(w) = &t.width
                            && let Ok(s) = d.templates.render_inline(w, &ctx)
                            && let Ok(n) = s.trim().parse::<u16>()
                            && n > 0
                        {
                            self.size.cols = n;
                        }
                        r
                    }
                    Action::Ask(a) => match d.templates.render_inline(&a.prompt, &ctx) {
                        Ok(prompt) => {
                            let before = std::mem::take(&mut run.resp.chunks);
                            let answer = io.ask(before, prompt.into_bytes(), a.echo).await;
                            match answer {
                                Some(bytes) => {
                                    run.input.insert(
                                        a.var.clone(),
                                        Json::String(String::from_utf8_lossy(&bytes).into_owned()),
                                    );
                                    run.input_raw.insert(a.var.clone(), bytes);
                                }
                                None => run.stop = true,
                            }
                            Ok(())
                        }
                        Err(e) => Err(e),
                    },
                    Action::Authenticate(a) => match d.templates.render_inline(&a.username, &ctx) {
                        Ok(username) => {
                            let secret = run
                                .input_raw
                                .get(&a.secret_var)
                                .cloned()
                                .unwrap_or_default();
                            let secret = match String::from_utf8(secret) {
                                Ok(password) => CapturedSecret::Plaintext { password },
                                Err(e) => CapturedSecret::PlaintextBytes {
                                    password: e.into_bytes(),
                                },
                            };
                            let credential = CapturedCredential {
                                mechanism: "password".to_owned(),
                                username: Some(username),
                                domain: None,
                                workstation: None,
                                secret,
                            };
                            let decision = self
                                .ctx
                                .hooks
                                .auth
                                .check(&self.ctx.conn, &a.service, &credential)
                                .await;
                            let accepted = matches!(decision, AuthDecision::Accept { .. });
                            self.ctx.emit(ShellEvent::Credential {
                                context: a.service.clone(),
                                credential,
                                accepted,
                            });
                            let next = if accepted { &a.then } else { &a.otherwise };
                            self.run_actions(d, next, run, io, raw).await;
                            Ok(())
                        }
                        Err(e) => Err(e),
                    },
                    Action::If(c) => match d.templates.eval_bool(&c.cond, &ctx) {
                        Ok(b) => {
                            let next = if b { &c.then } else { &c.otherwise };
                            self.run_actions(d, next, run, io, raw).await;
                            Ok(())
                        }
                        Err(e) => Err(e),
                    },
                    Action::Miss => {
                        let first = run
                            .line
                            .split_whitespace()
                            .next()
                            .unwrap_or_default()
                            .to_owned();
                        let text = self.not_captured_text(&run.line, &first);
                        let words = run.line.split_whitespace().map(str::to_owned).collect();
                        self.push_miss(run, raw, words, MissReason::NotCaptured, text)
                            .await;
                        run.stop = true;
                        Ok(())
                    }
                };
                if let Err(e) = res {
                    self.ctx.render_anomaly(&e.to_string());
                    let first = run
                        .line
                        .split_whitespace()
                        .next()
                        .unwrap_or_default()
                        .to_owned();
                    let text = self.not_captured_text(&run.line, &first);
                    let words = run.line.split_whitespace().map(str::to_owned).collect();
                    self.push_miss(
                        run,
                        raw,
                        words,
                        MissReason::RenderFailed {
                            detail: e.to_string(),
                        },
                        text,
                    )
                    .await;
                    run.stop = true;
                }
            }
            if run.resp.truncated() {
                self.ctx.emit(ShellEvent::Anomaly {
                    kind: "output_truncated".to_owned(),
                    detail: format!("{max} bytes"),
                });
            }
        })
    }
}

impl LineAssist for CliEngine {
    fn complete(&self, before_cursor: &[u8]) -> CompletionResult {
        self.complete_impl(&String::from_utf8_lossy(before_cursor))
    }

    fn help(&self, before_cursor: &[u8]) -> Option<Vec<u8>> {
        self.help_impl(&String::from_utf8_lossy(before_cursor))
            .map(String::into_bytes)
    }
}

fn is_mac(w: &str) -> bool {
    let hex = |s: &str, n: usize| s.len() == n && s.chars().all(|c| c.is_ascii_hexdigit());
    let parts: Vec<&str> = w.split([':', '-']).collect();
    if parts.len() == 6 {
        return parts.iter().all(|p| hex(p, 2));
    }
    let dotted: Vec<&str> = w.split('.').collect();
    dotted.len() == 3 && dotted.iter().all(|p| hex(p, 4))
}

fn json_key(v: &Json) -> String {
    match v {
        Json::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn convert(s: &str, kind: ValueKind) -> Json {
    match kind {
        ValueKind::String => Json::String(s.to_owned()),
        ValueKind::Int => s
            .trim()
            .parse::<i64>()
            .map_or_else(|_| Json::String(s.to_owned()), Json::from),
        ValueKind::Bool => Json::Bool(matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "yes" | "enable" | "on"
        )),
        ValueKind::Auto => s
            .trim()
            .parse::<i64>()
            .map_or_else(|_| Json::String(s.to_owned()), Json::from),
        ValueKind::List => Json::Array(
            tokenize(s, true, 4096)
                .into_iter()
                .map(|t| Json::String(t.text))
                .collect(),
        ),
    }
}

/// Reads `path` in `root`.
pub fn json_get<'a>(root: &'a Json, path: &[String]) -> Option<&'a Json> {
    let mut cur = root;
    for k in path {
        cur = match cur {
            Json::Object(m) => m.get(k)?,
            Json::Array(a) => a.get(k.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

fn json_slot<'a>(root: &'a mut Json, path: &[String]) -> Option<&'a mut Json> {
    let mut cur = root;
    for k in path {
        if !matches!(cur, Json::Object(_) | Json::Array(_)) {
            *cur = Json::Object(serde_json::Map::new());
        }
        cur = match cur {
            Json::Object(m) => m.entry(k.clone()).or_insert(Json::Null),
            Json::Array(a) => a.get_mut(k.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

/// Sets `path` in `root` to `v`, creating objects on the way. Returns the old value.
pub fn json_set(root: &mut Json, path: &[String], v: Json) -> Option<Json> {
    let slot = json_slot(root, path)?;
    let old = std::mem::replace(slot, v);
    (!old.is_null()).then_some(old)
}

/// Appends `v` to the list at `path` (created if missing).
pub fn json_append(root: &mut Json, path: &[String], v: Json) -> Option<Json> {
    let slot = json_slot(root, path)?;
    match slot {
        Json::Array(a) => a.push(v),
        Json::Null => *slot = Json::Array(vec![v]),
        other => {
            let prev = std::mem::take(other);
            *other = Json::Array(vec![prev, v]);
        }
    }
    None
}

/// Removes `path` from `root`. Returns the removed value.
pub fn json_unset(root: &mut Json, path: &[String]) -> Option<Json> {
    let (last, parent) = path.split_last()?;
    let mut cur = root;
    for k in parent {
        cur = match cur {
            Json::Object(m) => m.get_mut(k)?,
            Json::Array(a) => a.get_mut(k.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    match cur {
        Json::Object(m) => m.shift_remove(last),
        Json::Array(a) => {
            let i = last.parse::<usize>().ok()?;
            (i < a.len()).then(|| a.remove(i))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizer_offsets_and_quotes() {
        let t = tokenize("  show  ip \"a b\" x", true, 10);
        let v: Vec<(&str, usize)> = t.iter().map(|t| (t.text.as_str(), t.start)).collect();
        assert_eq!(v, vec![("show", 2), ("ip", 8), ("a b", 11), ("x", 17)]);
        assert_eq!(tokenize("a b c", false, 2).len(), 2);
    }

    #[test]
    fn json_paths() {
        let mut j = serde_json::json!({"a": {"b": 1}, "l": [1, 2]});
        assert_eq!(
            json_set(&mut j, &["a".into(), "b".into()], Json::from(2)),
            Some(Json::from(1))
        );
        json_set(&mut j, &["x".into(), "y".into()], Json::from("z"));
        assert_eq!(j["x"]["y"], "z");
        json_append(&mut j, &["l".into()], Json::from(3));
        assert_eq!(j["l"], serde_json::json!([1, 2, 3]));
        assert_eq!(
            json_unset(&mut j, &["l".into(), "0".into()]),
            Some(Json::from(1))
        );
        assert_eq!(json_unset(&mut j, &["nope".into(), "x".into()]), None);
        assert_eq!(
            json_get(&j, &["a".into(), "b".into()]),
            Some(&Json::from(2))
        );
    }

    #[test]
    fn mac_forms() {
        assert!(is_mac("00:11:22:aa:bb:cc"));
        assert!(is_mac("0011.22aa.bbcc"));
        assert!(!is_mac("0011.22aa"));
    }
}
