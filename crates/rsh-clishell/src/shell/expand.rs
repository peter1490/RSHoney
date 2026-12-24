//! Word expansion: tilde, parameters and their `${…}` operators, command substitution,
//! arithmetic, field splitting on `IFS`, brace expansion and pathname expansion.

use std::collections::BTreeMap;
use std::sync::Arc;

use minijinja::value::Value;
use rsh_base::BoxFuture;

use super::arith::{self, ArithEnv, ArithError};
use super::brace;
use super::engine::{Outcome, ShellEngine, bracket, fnmatch_metered};
use super::octets;
use super::syntax::{Anchor, ParamOp, Part, Subscript, Word, valid_name};
use super::vars::Key;
use crate::engine::{Interaction, Response, SessionCtx, Stream};
use crate::event::ShellEvent;
use crate::meter::Meter;

/// What one field or list element costs besides its bytes.
pub(super) const ENTRY_COST: usize = 32;

/// Bytes a list of strings takes, for charging before it is copied or joined.
pub(super) fn list_cost<S: AsRef<str>>(items: &[S]) -> usize {
    items.iter().fold(0usize, |a, s| {
        a.saturating_add(s.as_ref().len())
            .saturating_add(ENTRY_COST)
    })
}

#[derive(Default)]
pub(super) struct Field {
    pub bytes: Vec<u8>,
    /// Whether each byte may act as a pattern character (not quoted).
    pub active: Vec<bool>,
    pub started: bool,
}

/// Fields under construction.
pub(super) struct Fields {
    pub done: Vec<Field>,
    pub cur: Field,
    /// The bytes of `IFS`, as a table: it may be as long as any variable.
    ifs: [bool; 256],
    pub max: usize,
    /// Whether a word that does not fit ends the line, rather than go on as its first part.
    whole: bool,
    /// Every byte put into a field is charged to the line.
    ctx: Arc<SessionCtx>,
}

impl Fields {
    fn new(ifs: Vec<u8>, max: usize, ctx: Arc<SessionCtx>) -> Self {
        ctx.meter.work(ifs.len() as u64 / 8);
        let mut table = [false; 256];
        for b in ifs {
            table[usize::from(b)] = true;
        }
        Self {
            done: Vec::new(),
            cur: Field::default(),
            ifs: table,
            max,
            whole: true,
            ctx,
        }
    }

    /// Says that not all of a word fitted.
    fn overflowed(&self) {
        if self.whole {
            self.ctx.meter.overrun();
        }
    }

    fn lit(&mut self, b: &[u8], active: bool) {
        let room = self.max.saturating_sub(self.cur.bytes.len());
        if b.len() > room {
            self.overflowed();
        }
        let b = b.get(..b.len().min(room)).unwrap_or_default();
        if self.ctx.meter.build(b.len()) {
            self.cur.bytes.extend_from_slice(b);
            self.cur.active.extend(std::iter::repeat_n(active, b.len()));
        }
        self.cur.started = true;
    }

    fn end_field(&mut self, force: bool) {
        if (self.cur.started || force)
            && self.done.len() < self.max
            && self.ctx.meter.build(ENTRY_COST)
        {
            self.done.push(std::mem::take(&mut self.cur));
        } else {
            self.cur = Field::default();
        }
    }

    /// Appends an unquoted expansion result, split on `IFS`.
    fn split(&mut self, value: &[u8]) {
        if !self.ifs.contains(&true) {
            if !value.is_empty() {
                self.lit(value, true);
            }
            return;
        }
        if !self.ctx.meter.build(value.len()) {
            return;
        }
        let ifs = self.ifs;
        let is_delim = |b: u8| ifs[usize::from(b)];
        let is_ws = |b: u8| is_delim(b) && matches!(b, b' ' | b'\t' | b'\n');
        let mut i = 0usize;
        while let Some(&b) = value.get(i) {
            if is_delim(b) {
                let mut j = i;
                while value.get(j).is_some_and(|c| is_ws(*c)) {
                    j += 1;
                }
                let mut hard = false;
                if let Some(&c) = value.get(j)
                    && is_delim(c)
                    && !is_ws(c)
                {
                    hard = true;
                    j += 1;
                    while value.get(j).is_some_and(|c| is_ws(*c)) {
                        j += 1;
                    }
                }
                self.end_field(hard);
                i = j;
            } else {
                if self.cur.bytes.len() < self.max {
                    self.cur.bytes.push(b);
                    self.cur.active.push(true);
                } else {
                    self.overflowed();
                }
                self.cur.started = true;
                i += 1;
            }
        }
    }

    fn finish(mut self) -> Vec<Field> {
        if self.cur.started {
            self.done.push(self.cur);
        }
        self.done
    }
}

/// The parameter an operator of `${…}` was given.
struct Operand<'a> {
    name: &'a str,
    subject: Subject,
    /// The key a subscript resolved to.
    key: Option<Key>,
    /// No subscript was written.
    whole: bool,
}

/// Null or (without `colon`) only unset.
fn unset_or_null(subject: &Subject, colon: bool) -> bool {
    match subject {
        Subject::One(None) => true,
        Subject::One(Some(v)) => colon && v.is_empty(),
        Subject::List { items, .. } => {
            items.is_empty() || colon && items.iter().all(String::is_empty) && items.len() == 1
        }
    }
}

/// Variables as arithmetic sees them.
struct ArithVars<'a>(&'a mut ShellEngine);

impl ArithEnv for ArithVars<'_> {
    fn get_var(&mut self, name: &str) -> Option<String> {
        self.0.lookup(name)
    }

    fn set_var(&mut self, name: &str, value: i64) {
        self.0.set_var(name.to_owned(), value.to_string());
    }

    fn is_assoc(&mut self, name: &str) -> bool {
        self.0.vars.is_assoc(name)
    }

    fn get_element(&mut self, name: &str, key: &str) -> Option<String> {
        let key = self.0.element_key(name, key)?;
        self.0.vars.element(name, &key).map(str::to_owned)
    }

    fn set_element(&mut self, name: &str, key: &str, value: i64) {
        if let Some(key) = self.0.element_key(name, key) {
            self.0.set_element(name, &key, &value.to_string());
        }
    }

    fn charge(&mut self, n: u64) -> bool {
        self.0.ctx.meter.work(n)
    }

    fn require_set(&self) -> bool {
        self.0.opts.nounset
            && self
                .0
                .d
                .option("set", "nounset_in_arithmetic")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
    }
}

/// What `${…}` operates on.
enum Subject {
    /// One value (`None`: unset).
    One(Option<String>),
    /// `$@`, `$*`, `${a[@]}`, `${a[*]}`: a list, joined into one word for the `*` forms.
    List { items: Vec<String>, star: bool },
}

/// The value holding the bytes an expansion or a command line gave.
fn value_of(b: &[u8]) -> String {
    octets::decode(b)
}

impl ShellEngine {
    pub(super) fn ifs(&self) -> Vec<u8> {
        match self.vars.get("IFS") {
            Some(v) => octets::encode(v).into_owned(),
            None => b" \t\n".to_vec(),
        }
    }

    /// The key a subscript's resolved text names: a number (negative ones count from the
    /// end) for an indexed array, the text itself for an associative one.
    pub(super) fn element_key(&self, name: &str, text: &str) -> Option<Key> {
        if self.vars.is_assoc(name) {
            return Some(Key::Name(text.to_owned()));
        }
        let n: i64 = text.trim().parse().ok()?;
        match u64::try_from(n) {
            Ok(i) => Some(Key::Index(i)),
            Err(_) => self
                .vars
                .end_index(name)
                .checked_sub(n.unsigned_abs())
                .map(Key::Index),
        }
    }

    /// Expands and resolves the subscript of `name[…]`; `None` after an error (reported).
    pub(super) async fn subscript_key(
        &mut self,
        name: &str,
        sub: &Word,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Option<Key> {
        let text = value_of(&self.expand_flat(sub, out, io).await);
        if self.expand_failed {
            return None;
        }
        if self.vars.is_assoc(name) {
            return Some(Key::Name(text));
        }
        let n = self.arith_eval(&text, out).await?;
        let key = self.element_key(name, &n.to_string());
        if key.is_none() {
            let mut x = BTreeMap::new();
            x.insert("name", Value::from(name.to_owned()));
            x.insert("subscript", Value::from(text));
            self.expansion_error("bad_subscript", x, out).await;
        }
        key
    }

    /// Expands a word into fields: split (`split`) and globbed (`glob`) as the context asks.
    pub(super) fn expand_word<'a>(
        &'a mut self,
        w: &'a Word,
        glob: bool,
        split: bool,
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Vec<Vec<u8>>> {
        let max = self.ctx.limits.max_variable_bytes.max(4096);
        self.expand_within(w, max, glob, split, out, io)
    }

    fn expand_within<'a>(
        &'a mut self,
        w: &'a Word,
        max: usize,
        glob: bool,
        split: bool,
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Vec<Vec<u8>>> {
        Box::pin(async move {
            let mut f = Fields::new(self.ifs(), max, Arc::clone(&self.ctx));
            self.expand_parts(&w.parts, &mut f, split, false, out, io)
                .await;
            let fields = f.finish();
            let mut result = Vec::new();
            for f in fields {
                let has_glob = f
                    .bytes
                    .iter()
                    .zip(&f.active)
                    .any(|(b, a)| *a && matches!(b, b'*' | b'?' | b'['));
                if glob && has_glob && !self.opts.noglob {
                    let matches = self.glob(&f.bytes, &f.active);
                    if !matches.is_empty() {
                        result.extend(matches);
                        continue;
                    }
                    // `shopt -s nullglob`: a pattern that matches nothing is no word.
                    if self.shopts.get("nullglob") == Some(&true) {
                        continue;
                    }
                }
                result.push(f.bytes);
            }
            result
        })
    }

    /// Expands a word to one string: no field splitting, no globbing (assignments,
    /// here-documents, `case` words).
    pub(super) async fn expand_flat(
        &mut self,
        w: &Word,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Vec<u8> {
        self.expand_word(w, false, false, out, io).await.join(&b' ')
    }

    /// The body of a here-document or a here-string: what a command reads, not a value the
    /// shell keeps, so it is bounded as a file is.
    pub(super) async fn expand_data(
        &mut self,
        w: &Word,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Vec<u8> {
        let max = self.ctx.limits.max_file_bytes.max(4096);
        self.expand_within(w, max, false, false, out, io)
            .await
            .join(&b' ')
    }

    /// Expands a pattern: bytes and which of them are active pattern characters.
    pub(super) async fn expand_pattern(
        &mut self,
        w: &Word,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> (Vec<u8>, Vec<bool>) {
        let mut f = Fields::new(
            Vec::new(),
            self.ctx.limits.max_variable_bytes.max(4096),
            Arc::clone(&self.ctx),
        );
        // A pattern is matched as far as it is held.
        f.whole = false;
        self.expand_parts(&w.parts, &mut f, false, false, out, io)
            .await;
        let mut bytes = Vec::new();
        let mut active = Vec::new();
        for (k, fl) in f.finish().into_iter().enumerate() {
            if k > 0 {
                bytes.push(b' ');
                active.push(false);
            }
            bytes.extend(fl.bytes);
            active.extend(fl.active);
        }
        (bytes, active)
    }

    /// Expands command words: brace expansion first (when the dialect has it), then the
    /// rest, within the limits.
    pub(super) fn expand_words<'a>(
        &'a mut self,
        words: &'a [Word],
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Vec<Vec<u8>>> {
        Box::pin(async move {
            let mut v = Vec::new();
            let cap = self.ctx.limits.max_tokens.saturating_mul(4);
            for w in words {
                if self.exhausted() {
                    break;
                }
                // Every word a brace expansion produces is a copy of the whole one.
                let size = w.raw.len().saturating_add(ENTRY_COST);
                let affordable = (self.ctx.meter.memory_left() / size).max(1);
                let braced = if self.d.dialect.grammar.brace_expansion {
                    brace::expand(w, self.ctx.limits.max_brace_expansion.min(affordable))
                } else {
                    None
                };
                match braced {
                    Some((ws, truncated)) => {
                        if truncated {
                            self.ctx.emit(ShellEvent::Anomaly {
                                kind: "brace_expansion_limit".into(),
                                detail: w.display(),
                            });
                        }
                        for bw in &ws {
                            if self.exhausted() || !self.ctx.meter.build(size) {
                                break;
                            }
                            v.extend(self.expand_word(bw, true, true, out, io).await);
                            if v.len() > cap.max(self.ctx.limits.max_brace_expansion) {
                                break;
                            }
                        }
                    }
                    None => v.extend(self.expand_word(w, true, true, out, io).await),
                }
                if v.len() > cap.max(self.ctx.limits.max_brace_expansion) {
                    break;
                }
            }
            v
        })
    }

    /// Emits a value into the fields as the quoting asks.
    fn emit(f: &mut Fields, v: &[u8], quoted: bool, split: bool) {
        if quoted {
            f.lit(v, false);
        } else if split {
            f.split(v);
        } else {
            f.lit(v, true);
        }
    }

    fn expand_parts<'a>(
        &'a mut self,
        parts: &'a [Part],
        f: &'a mut Fields,
        split: bool,
        split_lits: bool,
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for part in parts {
                if self.expand_failed || self.interrupted || !self.ctx.meter.work(8) {
                    return;
                }
                // A quoted expansion makes a field even when it expands to nothing;
                // `"$@"` and `"${a[@]}"` alone may make none.
                let quoted_field = match part {
                    Part::Param { name, quoted } => *quoted && name != "@",
                    Part::Expand {
                        name,
                        index,
                        quoted,
                        ..
                    } => {
                        *quoted && name != "@" && !matches!(index.as_deref(), Some(Subscript::All))
                    }
                    _ => false,
                };
                if quoted_field {
                    f.lit(b"", false);
                }
                match part {
                    Part::Lit { bytes, quoted } => {
                        if !quoted && split_lits && split {
                            f.split(bytes);
                        } else {
                            f.lit(bytes, !quoted);
                        }
                    }
                    Part::Tilde { user } => {
                        let h = self.home_of(user).unwrap_or_else(|| format!("~{user}"));
                        f.lit(&octets::encode(&h), false);
                    }
                    Part::Param { name, quoted } => {
                        self.expand_param(name, *quoted, f, split, out).await;
                    }
                    Part::Subst { src, quoted } => {
                        let v = self.substitute(src, out, io).await;
                        Self::emit(f, &v, *quoted, split);
                    }
                    Part::ProcSubst { src, input } => {
                        let path = self.process_substitution(src, *input, out, io).await;
                        f.lit(&octets::encode(&path), false);
                    }
                    Part::Arith { expr, quoted } => {
                        if let Some(v) = self.arith_word(expr, out, io).await {
                            Self::emit(f, v.to_string().as_bytes(), *quoted, split);
                        }
                    }
                    Part::Expand {
                        name,
                        index,
                        op,
                        arg,
                        arg2,
                        quoted,
                    } => {
                        self.expand_op(
                            name,
                            index.as_deref(),
                            *op,
                            arg.as_ref(),
                            arg2.as_ref(),
                            *quoted,
                            f,
                            split,
                            out,
                            io,
                        )
                        .await;
                    }
                }
            }
        })
    }

    async fn expand_param(
        &mut self,
        name: &str,
        quoted: bool,
        f: &mut Fields,
        split: bool,
        out: &mut Response,
    ) {
        if matches!(name, "@" | "*") && !self.ctx.meter.build(list_cost(&self.positional)) {
            return;
        }
        match name {
            "@" if quoted => {
                let args = self.positional.clone();
                for (k, a) in args.iter().enumerate() {
                    if k > 0 {
                        f.end_field(true);
                    }
                    f.lit(&octets::encode(a), false);
                }
            }
            "@" | "*" if !quoted => {
                let args = self.positional.clone();
                for (k, a) in args.iter().enumerate() {
                    if k > 0 {
                        if split {
                            f.end_field(false);
                        } else {
                            f.lit(b" ", true);
                        }
                    }
                    Self::emit(f, &octets::encode(a), false, split);
                }
            }
            "*" => {
                let sep = self.ifs().first().map(|c| vec![*c]).unwrap_or_default();
                let joined = self.positional.join(&value_of(&sep));
                f.lit(&octets::encode(&joined), false);
            }
            _ => match self.lookup(name) {
                Some(v) => {
                    self.ctx.meter.work(v.len() as u64 / 16);
                    Self::emit(f, &octets::encode(&v), quoted, split);
                }
                None => {
                    if self.opts.nounset {
                        self.unset_error(name, out).await;
                    }
                }
            },
        }
    }

    /// `set -u`: an unset parameter aborts the command.
    pub(super) async fn unset_error(&mut self, name: &str, out: &mut Response) {
        let mut x = BTreeMap::new();
        x.insert("name", Value::from(name.to_owned()));
        self.expansion_error("parameter_unset", x, out).await;
    }

    /// Reports an expansion error (shell text `key`) and aborts the command; a
    /// non-interactive shell exits.
    pub(super) async fn expansion_error(
        &mut self,
        key: &str,
        extra: BTreeMap<&'static str, Value>,
        out: &mut Response,
    ) {
        // A dialect may word what goes wrong in `let` on its own.
        let shell = if self.in_let && self.d.dialect.texts.contains_key(&format!("let.{key}")) {
            "let".to_owned()
        } else {
            self.d.dialect.shell_name.clone()
        };
        let mut o = Outcome::default();
        self.fail(&mut o, &shell, key, extra, 1);
        if let Some(reason) = o.missing.take() {
            let words = String::from_utf8_lossy(&self.line)
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            self.resolve_miss(&mut o, reason, words, None).await;
        }
        if let Some(s) = o.source {
            out.degrade_to(s);
        }
        let max = self.output_bound();
        self.emit_err(out, &o.stderr);
        out.push(Stream::Stdout, &o.stdout, 0, max);
        self.status = o.status;
        self.expand_failed = true;
        if !self.in_let && !(self.interactive && self.depth == 0) {
            self.logout = true;
        }
    }

    /// Expands and evaluates an arithmetic word; `None` after an error (reported).
    pub(super) async fn arith_word(
        &mut self,
        expr: &Word,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Option<i64> {
        let src = self.expand_flat(expr, out, io).await;
        if self.expand_failed {
            return None;
        }
        self.arith_eval(&value_of(&src), out).await
    }

    /// Evaluates an expanded arithmetic expression; `None` after an error (reported).
    pub(super) async fn arith_eval(&mut self, src: &str, out: &mut Response) -> Option<i64> {
        let depth = self.ctx.limits.max_syntax_depth;
        // `**` is no operator of every shell (option `arith.power`).
        let power = self
            .d
            .option("arith", "power")
            .and_then(serde_json::Value::as_bool)
            != Some(false);
        let r = match src.find("**") {
            Some(at) if !power => Err(ArithError::Syntax {
                token: src.get(at..).unwrap_or_default().to_owned(),
            }),
            _ => arith::eval(src, &mut ArithVars(self), depth),
        };
        match r {
            Ok(v) => Some(v),
            Err(e) => {
                self.arith_error(src, &e, out).await;
                None
            }
        }
    }

    async fn arith_error(&mut self, src: &str, e: &ArithError, out: &mut Response) {
        if *e == ArithError::Exhausted {
            self.expand_failed = true;
            return;
        }
        if let ArithError::Unbound { name } = e {
            self.unset_error(name, out).await;
            return;
        }
        let mut x = BTreeMap::new();
        let builtin = if self.in_let { "let: " } else { "" };
        x.insert("expr", Value::from(format!("{builtin}{}", src.trim())));
        x.insert("raw", Value::from(src.to_owned()));
        x.insert("token", Value::from(e.token().to_owned()));
        let key = format!("arith_{}", e.key());
        self.expansion_error(&key, x, out).await;
    }

    fn positional_slice(&self, off: i64, len: Option<i64>) -> Vec<String> {
        // `${@:0}` includes `$0`.
        let mut all = vec![self.d.dialect.shell_name.clone()];
        all.extend(self.positional.iter().cloned());
        let n = i64::try_from(all.len()).unwrap_or(i64::MAX);
        let start = if off < 0 { n.saturating_add(off) } else { off };
        if start < 0 || start > n {
            return Vec::new();
        }
        let end = match len {
            None => n,
            Some(l) if l < 0 => n.saturating_add(l),
            Some(l) => start.saturating_add(l).min(n),
        };
        if end <= start {
            return Vec::new();
        }
        let (s, e) = (
            usize::try_from(start).unwrap_or(0),
            usize::try_from(end).unwrap_or(0),
        );
        all.get(s..e).unwrap_or_default().to_vec()
    }

    /// Puts the items of a list expansion into the fields.
    fn emit_list(&self, f: &mut Fields, items: &[String], star: bool, quoted: bool, split: bool) {
        if quoted && star {
            let sep = self.ifs().first().map(|c| vec![*c]).unwrap_or_default();
            if self.ctx.meter.build(list_cost(items)) {
                f.lit(&octets::encode(&items.join(&value_of(&sep))), false);
            }
            return;
        }
        for (k, a) in items.iter().enumerate() {
            if k > 0 {
                if quoted {
                    f.end_field(true);
                } else if split {
                    f.end_field(false);
                } else {
                    f.lit(b" ", true);
                }
            }
            Self::emit(f, &octets::encode(a), quoted, split);
        }
    }

    fn emit_subject(&self, f: &mut Fields, subject: &Subject, quoted: bool, split: bool) {
        match subject {
            Subject::One(v) => {
                Self::emit(
                    f,
                    &octets::encode(v.as_deref().unwrap_or_default()),
                    quoted,
                    split,
                );
            }
            Subject::List { items, star } => self.emit_list(f, items, *star, quoted, split),
        }
    }

    /// The offset and length of `${v:off:len}`.
    async fn substring_bounds(
        &mut self,
        arg: Option<&Word>,
        arg2: Option<&Word>,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Option<(i64, Option<i64>)> {
        let off = match arg {
            Some(a) => self.arith_word(a, out, io).await?,
            None => 0,
        };
        let len = match arg2 {
            Some(a) => Some(self.arith_word(a, out, io).await?),
            None => None,
        };
        Some((off, len))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    /// `${name<op>…}`. Words nest through here, so the frame is kept small: finding the
    /// subject and most operators are futures of their own.
    async fn expand_op(
        &mut self,
        name: &str,
        index: Option<&Subscript>,
        op: ParamOp,
        arg: Option<&Word>,
        arg2: Option<&Word>,
        quoted: bool,
        f: &mut Fields,
        split: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) {
        let positional = name == "@" || name == "*";
        // Counting needs no copy of the elements.
        if op == ParamOp::Length {
            let count = match index {
                None if positional => Some(self.positional.len()),
                Some(Subscript::All | Subscript::Star) => Some(self.vars.values(name).len()),
                _ => None,
            };
            if let Some(n) = count {
                Self::emit(f, n.to_string().as_bytes(), quoted, split);
                return;
            }
        }
        let Some((subject, key)) = self.op_subject(name, index, op, out, io).await else {
            return;
        };
        match op {
            ParamOp::Default { colon } => {
                if unset_or_null(&subject, colon) {
                    if let Some(a) = arg {
                        self.expand_parts(&a.parts, f, split, !quoted, out, io)
                            .await;
                    }
                } else {
                    self.emit_subject(f, &subject, quoted, split);
                }
            }
            ParamOp::Alternate { colon } => {
                if !unset_or_null(&subject, colon)
                    && let Some(a) = arg
                {
                    self.expand_parts(&a.parts, f, split, !quoted, out, io)
                        .await;
                }
            }
            _ => {
                let from = Operand {
                    name,
                    subject,
                    key,
                    whole: index.is_none(),
                };
                self.op_apply(from, op, arg, arg2, quoted, f, split, out, io)
                    .await
            }
        }
    }

    /// What `${…}` operates on, with the key of a subscript; `None` when there is nothing
    /// further to do.
    fn op_subject<'a>(
        &'a mut self,
        name: &'a str,
        index: Option<&'a Subscript>,
        op: ParamOp,
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, Option<(Subject, Option<Key>)>> {
        Box::pin(async move {
            let positional = name == "@" || name == "*";
            let mut key = None;
            let subject = match index {
                None if positional => {
                    if !self.ctx.meter.build(list_cost(&self.positional)) {
                        return None;
                    }
                    Subject::List {
                        items: self.positional.clone(),
                        star: name == "*",
                    }
                }
                None => Subject::One(self.lookup(name)),
                Some(Subscript::At(w)) => {
                    let k = self.subscript_key(name, w, out, io).await?;
                    let v = self.vars.element(name, &k).map(str::to_owned);
                    key = Some(k);
                    Subject::One(v)
                }
                Some(sub @ (Subscript::All | Subscript::Star)) => {
                    let size = self.vars.values(name).iter().fold(0usize, |a, v| {
                        a.saturating_add(v.len()).saturating_add(ENTRY_COST)
                    });
                    if !self.ctx.meter.build(size) {
                        return None;
                    }
                    let items = if op == ParamOp::Keys {
                        self.vars.keys(name).iter().map(Key::to_string).collect()
                    } else {
                        self.vars
                            .values(name)
                            .iter()
                            .map(|v| v.to_string())
                            .collect()
                    };
                    Subject::List {
                        items,
                        star: *sub == Subscript::Star,
                    }
                }
            };
            if let Subject::One(Some(v)) = &subject {
                self.ctx.meter.work(v.len() as u64 / 4);
            }
            Some((subject, key))
        })
    }

    /// The operators of `${…}` other than `-` and `+`.
    #[allow(clippy::too_many_arguments)]
    fn op_apply<'a>(
        &'a mut self,
        from: Operand<'a>,
        op: ParamOp,
        arg: Option<&'a Word>,
        arg2: Option<&'a Word>,
        quoted: bool,
        f: &'a mut Fields,
        split: bool,
        out: &'a mut Response,
        io: &'a mut dyn Interaction,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let Operand {
                name,
                subject,
                key,
                whole,
            } = from;
            match op {
                ParamOp::Value => {
                    if matches!(subject, Subject::One(None)) && self.opts.nounset {
                        self.unset_error(name, out).await;
                        return;
                    }
                    if matches!(subject, Subject::One(None)) && !quoted {
                        return;
                    }
                    self.emit_subject(f, &subject, quoted, split);
                }
                ParamOp::Keys => self.emit_subject(f, &subject, quoted, split),
                ParamOp::Length => {
                    let n = match &subject {
                        Subject::One(None) if self.opts.nounset => {
                            self.unset_error(name, out).await;
                            return;
                        }
                        Subject::One(v) => v.as_deref().unwrap_or_default().chars().count(),
                        Subject::List { items, .. } => items.len(),
                    };
                    Self::emit(f, n.to_string().as_bytes(), quoted, split);
                }
                ParamOp::Assign { colon } => {
                    if unset_or_null(&subject, colon) {
                        let v = match arg {
                            Some(a) => self.expand_flat(a, out, io).await,
                            None => Vec::new(),
                        };
                        let list = matches!(subject, Subject::List { .. });
                        if valid_name(name.as_bytes()) && !list {
                            match &key {
                                Some(k) => self.set_element(name, k, &value_of(&v)),
                                None => self.set_var(name.to_owned(), value_of(&v)),
                            }
                            Self::emit(f, &v, quoted, split);
                        } else {
                            let mut x = BTreeMap::new();
                            x.insert("name", Value::from(name.to_owned()));
                            self.expansion_error("parameter_assign", x, out).await;
                        }
                    } else {
                        self.emit_subject(f, &subject, quoted, split);
                    }
                }
                ParamOp::Error { colon } => {
                    if unset_or_null(&subject, colon) {
                        let msg = match arg {
                            Some(a) => self.expand_flat(a, out, io).await,
                            None => Vec::new(),
                        };
                        let mut x = BTreeMap::new();
                        x.insert("name", Value::from(name.to_owned()));
                        x.insert("message", Value::from(value_of(&msg)));
                        x.insert("unset", Value::from(matches!(subject, Subject::One(None))));
                        self.expansion_error("parameter_null", x, out).await;
                    } else {
                        self.emit_subject(f, &subject, quoted, split);
                    }
                }
                ParamOp::TrimPrefix { .. }
                | ParamOp::TrimSuffix { .. }
                | ParamOp::Replace { .. }
                | ParamOp::Case { .. } => {
                    if matches!(subject, Subject::One(None)) && self.opts.nounset {
                        self.unset_error(name, out).await;
                        return;
                    }
                    let (pat, active) = match arg {
                        Some(a) => self.expand_pattern(a, out, io).await,
                        None => (Vec::new(), Vec::new()),
                    };
                    let rep = match arg2 {
                        Some(a) => self.expand_flat(a, out, io).await,
                        None => Vec::new(),
                    };
                    let ctx = Arc::clone(&self.ctx);
                    let meter = &ctx.meter;
                    let change = |v: &str| -> String {
                        if !meter.work(v.len() as u64 / 4 + 1) {
                            return String::new();
                        }
                        match op {
                            ParamOp::TrimPrefix { longest } => value_of(&trim(
                                &octets::encode(v),
                                &pat,
                                &active,
                                true,
                                longest,
                                meter,
                            )),
                            ParamOp::TrimSuffix { longest } => value_of(&trim(
                                &octets::encode(v),
                                &pat,
                                &active,
                                false,
                                longest,
                                meter,
                            )),
                            ParamOp::Replace { all, anchor } => value_of(&replace(
                                &octets::encode(v),
                                &pat,
                                &active,
                                &rep,
                                all,
                                anchor,
                                meter,
                            )),
                            ParamOp::Case { upper, all } => {
                                change_case(v, &pat, &active, upper, all, meter)
                            }
                            _ => v.to_owned(),
                        }
                    };
                    let changed = match &subject {
                        Subject::One(v) => {
                            Subject::One(Some(change(v.as_deref().unwrap_or_default())))
                        }
                        Subject::List { items, star } => Subject::List {
                            items: items.iter().map(|v| change(v)).collect(),
                            star: *star,
                        },
                    };
                    self.emit_subject(f, &changed, quoted, split);
                }
                ParamOp::Substring => {
                    let Some((off, len)) = self.substring_bounds(arg, arg2, out, io).await else {
                        return;
                    };
                    if let Subject::List { items, star } = &subject {
                        let slice = if whole {
                            self.positional_slice(off, len)
                        } else {
                            self.array_slice(name, items, off, len)
                        };
                        self.emit_list(f, &slice, *star, quoted, split);
                        return;
                    }
                    let Subject::One(v) = subject else {
                        return;
                    };
                    let chars: Vec<char> = v.unwrap_or_default().chars().collect();
                    let n = i64::try_from(chars.len()).unwrap_or(i64::MAX);
                    let start = if off < 0 { n.saturating_add(off) } else { off };
                    if start < 0 || start > n {
                        return;
                    }
                    let end = match len {
                        None => n,
                        Some(l) if l < 0 => n.saturating_add(l),
                        Some(l) => start.saturating_add(l).min(n),
                    };
                    if end < start {
                        let mut x = BTreeMap::new();
                        x.insert("expr", Value::from(len.unwrap_or(0).to_string()));
                        x.insert("token", Value::from(String::new()));
                        self.expansion_error("substring_negative", x, out).await;
                        return;
                    }
                    let s: String = chars
                        .get(usize::try_from(start).unwrap_or(0)..usize::try_from(end).unwrap_or(0))
                        .unwrap_or_default()
                        .iter()
                        .collect();
                    Self::emit(f, &octets::encode(&s), quoted, split);
                }
                ParamOp::Indirect => {
                    let target = match subject {
                        Subject::One(v) => v.unwrap_or_default(),
                        Subject::List { .. } => String::new(),
                    };
                    if target.is_empty()
                        || !valid_name(target.as_bytes()) && target.parse::<usize>().is_err()
                    {
                        let mut x = BTreeMap::new();
                        x.insert("name", Value::from(target));
                        self.expansion_error("bad_substitution", x, out).await;
                        return;
                    }
                    if let Some(v) = self.lookup(&target) {
                        Self::emit(f, &octets::encode(&v), quoted, split);
                    }
                }
                ParamOp::Invalid => {
                    let mut x = BTreeMap::new();
                    x.insert("name", Value::from(name.to_owned()));
                    self.expansion_error("bad_substitution", x, out).await;
                }
                ParamOp::Default { .. } | ParamOp::Alternate { .. } => {}
            }
        })
    }

    /// `${a[@]:off:len}`: from the first element whose index is at least `off` (negative:
    /// counted from the end), at most `len` elements.
    fn array_slice(&self, name: &str, items: &[String], off: i64, len: Option<i64>) -> Vec<String> {
        let keys = self.vars.keys(name);
        let first = if off < 0 {
            i64::try_from(self.vars.end_index(name))
                .unwrap_or(i64::MAX)
                .saturating_add(off)
        } else {
            off
        };
        let Ok(first) = u64::try_from(first) else {
            return Vec::new();
        };
        let take = match len {
            None => usize::MAX,
            Some(l) => usize::try_from(l).unwrap_or(0),
        };
        keys.iter()
            .zip(items)
            .enumerate()
            .filter(|(position, (key, _))| match key {
                Key::Index(i) => *i >= first,
                Key::Name(_) => *position as u64 >= first,
            })
            .map(|(_, (_, v))| v.clone())
            .take(take)
            .collect()
    }
}

/// `${v^}`, `${v^^}`, `${v,}`, `${v,,}`.
fn change_case(
    v: &str,
    pat: &[u8],
    active: &[bool],
    upper: bool,
    all: bool,
    meter: &Meter,
) -> String {
    let mut s = String::new();
    // A character may change to up to three.
    if !meter.build(v.len().saturating_mul(3)) {
        return s;
    }
    for (k, c) in v.chars().enumerate() {
        let pick = (all || k == 0) && {
            if pat.is_empty() {
                true
            } else {
                let mut buf = [0u8; 4];
                fnmatch_metered(pat, active, c.encode_utf8(&mut buf).as_bytes(), meter)
            }
        };
        if pick {
            if upper {
                s.extend(c.to_uppercase());
            } else {
                s.extend(c.to_lowercase());
            }
        } else {
            s.push(c);
        }
    }
    s
}

/// `${v#p}`, `${v##p}`, `${v%p}`, `${v%%p}`.
fn trim(
    v: &[u8],
    pat: &[u8],
    active: &[bool],
    prefix: bool,
    longest: bool,
    meter: &Meter,
) -> Vec<u8> {
    let n = v.len();
    let cuts: Box<dyn Iterator<Item = usize>> = match (prefix, longest) {
        (true, false) => Box::new(0..=n),
        (true, true) => Box::new((0..=n).rev()),
        (false, false) => Box::new((0..=n).rev()),
        (false, true) => Box::new(0..=n),
    };
    for k in cuts {
        if !meter.work(1) {
            break;
        }
        let (part, rest) = if prefix {
            (
                v.get(..k).unwrap_or_default(),
                v.get(k..).unwrap_or_default(),
            )
        } else {
            (
                v.get(k..).unwrap_or_default(),
                v.get(..k).unwrap_or_default(),
            )
        };
        if fnmatch_metered(pat, active, part, meter) {
            return rest.to_vec();
        }
    }
    v.to_vec()
}

/// How many bytes every match of a pattern has, or `None` if `*` lets them differ.
fn fixed_length(pat: &[u8], active: &[bool], meter: &Meter) -> Option<usize> {
    let (mut i, mut n) = (0usize, 0usize);
    while let Some(&c) = pat.get(i) {
        let mut len = 1;
        if active.get(i) == Some(&true) {
            if c == b'*' {
                return None;
            }
            if c == b'[' {
                let tail = pat.get(i..).unwrap_or_default();
                match bracket(tail, 0) {
                    Some((_, l)) => {
                        meter.work(l as u64);
                        len = l;
                    }
                    // Unclosed: an ordinary character.
                    None => {
                        meter.work(tail.len() as u64);
                    }
                }
            }
        }
        i = i.saturating_add(len);
        n = n.saturating_add(1);
    }
    Some(n)
}

/// `${v/p/r}` and its variants: the longest match at each position.
fn replace(
    v: &[u8],
    pat: &[u8],
    active: &[bool],
    rep: &[u8],
    all: bool,
    anchor: Anchor,
    meter: &Meter,
) -> Vec<u8> {
    let mut out = Vec::new();
    if pat.is_empty() {
        // Nothing matches at the start or the end only when the pattern is tied to it.
        let (first, last) = match anchor {
            Anchor::Start => (rep, v),
            Anchor::End => (v, rep),
            Anchor::Anywhere => return v.to_vec(),
        };
        if meter.append(&mut out, first) {
            meter.append(&mut out, last);
        }
        return out;
    }
    let n = v.len();
    let fixed = fixed_length(pat, active, meter);
    let mut i = 0usize;
    let mut replaced = false;
    while i <= n {
        if !meter.work(1) || (replaced && !all) || (anchor == Anchor::Start && i > 0) {
            break;
        }
        let mut found = None;
        // Without `*` only one length can match.
        let ends: Box<dyn Iterator<Item = usize>> = match (anchor, fixed) {
            (Anchor::End, _) => Box::new(std::iter::once(n)),
            (_, Some(l)) => Box::new(i.checked_add(l).filter(|j| *j <= n).into_iter()),
            _ => Box::new((i..=n).rev()),
        };
        for j in ends {
            if j < i {
                continue;
            }
            if !meter.work(1) {
                break;
            }
            if fnmatch_metered(pat, active, v.get(i..j).unwrap_or_default(), meter) {
                found = Some(j);
                break;
            }
        }
        match found {
            Some(j) if j > i || anchor != Anchor::Anywhere => {
                if !meter.append(&mut out, rep) {
                    break;
                }
                replaced = true;
                if j == i {
                    if let Some(&c) = v.get(i) {
                        out.push(c);
                    }
                    i += 1;
                } else {
                    i = j;
                }
            }
            _ => {
                if let Some(&c) = v.get(i) {
                    out.push(c);
                }
                i += 1;
            }
        }
    }
    if let Some(rest) = v.get(i.min(n)..) {
        meter.append(&mut out, rest);
    }
    out
}
