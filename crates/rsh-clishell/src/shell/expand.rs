//! Word expansion: tilde, parameters and their `${…}` operators, command substitution,
//! arithmetic, field splitting on `IFS`, brace expansion and pathname expansion.

use std::collections::BTreeMap;

use minijinja::value::Value;
use rsh_base::BoxFuture;

use super::arith::{self, ArithEnv, ArithError};
use super::brace;
use super::engine::{Outcome, ShellEngine};
use super::syntax::{Anchor, ParamOp, Part, Word, valid_name};
use crate::engine::{Interaction, Response, Stream};
use crate::event::ShellEvent;

/// Steps of pattern matching one `${…}` operator may spend.
const PATTERN_STEPS: u64 = 2_000_000;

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
    pub ifs: Vec<u8>,
    pub max: usize,
}

impl Fields {
    fn new(ifs: Vec<u8>, max: usize) -> Self {
        Self {
            done: Vec::new(),
            cur: Field::default(),
            ifs,
            max,
        }
    }

    fn lit(&mut self, b: &[u8], active: bool) {
        if self.cur.bytes.len() < self.max {
            self.cur.bytes.extend_from_slice(b);
            self.cur.active.extend(std::iter::repeat_n(active, b.len()));
        }
        self.cur.started = true;
    }

    fn end_field(&mut self, force: bool) {
        if (self.cur.started || force) && self.done.len() < self.max {
            self.done.push(std::mem::take(&mut self.cur));
        } else {
            self.cur = Field::default();
        }
    }

    /// Appends an unquoted expansion result, split on `IFS`.
    fn split(&mut self, value: &[u8]) {
        if self.ifs.is_empty() {
            if !value.is_empty() {
                self.lit(value, true);
            }
            return;
        }
        let ifs = self.ifs.clone();
        let is_delim = |b: u8| ifs.contains(&b);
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

/// Variables as arithmetic sees them.
struct ArithVars<'a>(&'a mut ShellEngine);

impl ArithEnv for ArithVars<'_> {
    fn get_var(&mut self, name: &str) -> Option<String> {
        self.0.lookup(name)
    }

    fn set_var(&mut self, name: &str, value: i64) {
        self.0.set_var(name.to_owned(), value.to_string());
    }
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Shell pattern matching with a shared step budget.
fn pmatch(pat: &[u8], active: &[bool], name: &[u8], steps: &mut u64) -> bool {
    if *steps == 0 {
        return false;
    }
    let cost = (name.len() as u64 + 1).saturating_mul(pat.len() as u64 + 1);
    *steps = steps.saturating_sub(cost);
    super::engine::fnmatch(pat, active, name)
}

impl ShellEngine {
    fn ifs(&self) -> Vec<u8> {
        match self.vars.get("IFS") {
            Some(v) => v.as_bytes().to_vec(),
            None => b" \t\n".to_vec(),
        }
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
        Box::pin(async move {
            let mut f = Fields::new(self.ifs(), self.ctx.limits.max_variable_bytes.max(4096));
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

    /// Expands a pattern: bytes and which of them are active pattern characters.
    pub(super) async fn expand_pattern(
        &mut self,
        w: &Word,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> (Vec<u8>, Vec<bool>) {
        let mut f = Fields::new(Vec::new(), self.ctx.limits.max_variable_bytes.max(4096));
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
    pub(super) async fn expand_words(
        &mut self,
        words: &[Word],
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        let cap = self.ctx.limits.max_tokens.saturating_mul(4);
        for w in words {
            let braced = if self.d.dialect.grammar.brace_expansion {
                brace::expand(w, self.ctx.limits.max_brace_expansion)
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
                if self.expand_failed || self.interrupted {
                    return;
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
                        f.lit(h.as_bytes(), false);
                    }
                    Part::Param { name, quoted } => {
                        self.expand_param(name, *quoted, f, split, out).await;
                    }
                    Part::Subst { src, quoted } => {
                        let v = self.substitute(src, out, io).await;
                        Self::emit(f, &v, *quoted, split);
                    }
                    Part::Arith { expr, quoted } => {
                        if let Some(v) = self.arith_word(expr, out, io).await {
                            Self::emit(f, v.to_string().as_bytes(), *quoted, split);
                        }
                    }
                    Part::Expand {
                        name,
                        op,
                        arg,
                        arg2,
                        quoted,
                    } => {
                        self.expand_op(
                            name,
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
        match name {
            "@" if quoted => {
                let args = self.positional.clone();
                for (k, a) in args.iter().enumerate() {
                    if k > 0 {
                        f.end_field(true);
                    }
                    f.lit(a.as_bytes(), false);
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
                    Self::emit(f, a.as_bytes(), false, split);
                }
            }
            "*" => {
                let sep = self.ifs().first().map(|c| vec![*c]).unwrap_or_default();
                let joined = self.positional.join(&lossy(&sep));
                f.lit(joined.as_bytes(), false);
            }
            _ => match self.lookup(name) {
                Some(v) => Self::emit(f, v.as_bytes(), quoted, split),
                None => {
                    if self.opts.nounset {
                        self.unset_error(name, out).await;
                    }
                }
            },
        }
    }

    /// `set -u`: an unset parameter aborts the command.
    async fn unset_error(&mut self, name: &str, out: &mut Response) {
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
        let shell = self.d.dialect.shell_name.clone();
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
        let max = self.ctx.limits.max_output_bytes;
        out.push(Stream::Stderr, &o.stderr, 0, max);
        out.push(Stream::Stdout, &o.stdout, 0, max);
        self.status = o.status;
        self.expand_failed = true;
        if !(self.interactive && self.depth == 0) {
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
        self.arith_eval(&lossy(&src), out).await
    }

    /// Evaluates an expanded arithmetic expression; `None` after an error (reported).
    pub(super) async fn arith_eval(&mut self, src: &str, out: &mut Response) -> Option<i64> {
        let depth = self.ctx.limits.max_syntax_depth;
        let r = arith::eval(src, &mut ArithVars(self), depth);
        match r {
            Ok(v) => Some(v),
            Err(e) => {
                self.arith_error(src, &e, out).await;
                None
            }
        }
    }

    async fn arith_error(&mut self, src: &str, e: &ArithError, out: &mut Response) {
        let mut x = BTreeMap::new();
        x.insert("expr", Value::from(src.trim().to_owned()));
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

    #[allow(clippy::too_many_arguments)]
    async fn expand_op(
        &mut self,
        name: &str,
        op: ParamOp,
        arg: Option<&Word>,
        arg2: Option<&Word>,
        quoted: bool,
        f: &mut Fields,
        split: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) {
        let val = self.lookup(name);
        let unset_or_null = |colon: bool| match &val {
            None => true,
            Some(v) => colon && v.is_empty(),
        };
        let positional = name == "@" || name == "*";
        let value_or_unset = || val.clone().or_else(|| (!positional).then(String::new));
        match op {
            ParamOp::Length => {
                if val.is_none() && self.opts.nounset && !positional {
                    self.unset_error(name, out).await;
                    return;
                }
                let n = if positional {
                    self.positional.len()
                } else {
                    val.unwrap_or_default().chars().count()
                };
                Self::emit(f, n.to_string().as_bytes(), quoted, split);
            }
            ParamOp::Default { colon } => {
                if unset_or_null(colon) {
                    if let Some(a) = arg {
                        self.expand_parts(&a.parts, f, split, !quoted, out, io)
                            .await;
                    }
                } else {
                    self.expand_param(name, quoted, f, split, out).await;
                }
            }
            ParamOp::Assign { colon } => {
                if unset_or_null(colon) {
                    let v = match arg {
                        Some(a) => self.expand_flat(a, out, io).await,
                        None => Vec::new(),
                    };
                    if valid_name(name.as_bytes()) {
                        self.set_var(name.to_owned(), lossy(&v));
                        Self::emit(f, &v, quoted, split);
                    } else {
                        let mut x = BTreeMap::new();
                        x.insert("name", Value::from(name.to_owned()));
                        self.expansion_error("parameter_assign", x, out).await;
                    }
                } else {
                    self.expand_param(name, quoted, f, split, out).await;
                }
            }
            ParamOp::Error { colon } => {
                if unset_or_null(colon) {
                    let msg = match arg {
                        Some(a) => self.expand_flat(a, out, io).await,
                        None => Vec::new(),
                    };
                    let mut x = BTreeMap::new();
                    x.insert("name", Value::from(name.to_owned()));
                    x.insert("message", Value::from(lossy(&msg)));
                    x.insert("unset", Value::from(val.is_none()));
                    self.expansion_error("parameter_null", x, out).await;
                } else {
                    self.expand_param(name, quoted, f, split, out).await;
                }
            }
            ParamOp::Alternate { colon } => {
                if !unset_or_null(colon)
                    && let Some(a) = arg
                {
                    self.expand_parts(&a.parts, f, split, !quoted, out, io)
                        .await;
                }
            }
            ParamOp::TrimPrefix { longest } | ParamOp::TrimSuffix { longest } => {
                let Some(v) = value_or_unset() else {
                    return;
                };
                let (pat, active) = match arg {
                    Some(a) => self.expand_pattern(a, out, io).await,
                    None => (Vec::new(), Vec::new()),
                };
                let prefix = matches!(op, ParamOp::TrimPrefix { .. });
                let r = trim(v.as_bytes(), &pat, &active, prefix, longest);
                Self::emit(f, &r, quoted, split);
            }
            ParamOp::Replace { all, anchor } => {
                let Some(v) = value_or_unset() else {
                    return;
                };
                let (pat, active) = match arg {
                    Some(a) => self.expand_pattern(a, out, io).await,
                    None => (Vec::new(), Vec::new()),
                };
                let rep = match arg2 {
                    Some(a) => self.expand_flat(a, out, io).await,
                    None => Vec::new(),
                };
                let r = replace(v.as_bytes(), &pat, &active, &rep, all, anchor);
                Self::emit(f, &r, quoted, split);
            }
            ParamOp::Substring => {
                let off = match arg {
                    Some(a) => match self.arith_word(a, out, io).await {
                        Some(n) => n,
                        None => return,
                    },
                    None => 0,
                };
                let len = match arg2 {
                    Some(a) => match self.arith_word(a, out, io).await {
                        Some(n) => Some(n),
                        None => return,
                    },
                    None => None,
                };
                if positional {
                    let items = self.positional_slice(off, len);
                    for (k, a) in items.iter().enumerate() {
                        if k > 0 {
                            if quoted && name == "@" {
                                f.end_field(true);
                            } else if split && !quoted {
                                f.end_field(false);
                            } else {
                                f.lit(b" ", !quoted);
                            }
                        }
                        Self::emit(f, a.as_bytes(), quoted, split);
                    }
                    return;
                }
                let v = val.unwrap_or_default();
                let chars: Vec<char> = v.chars().collect();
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
                Self::emit(f, s.as_bytes(), quoted, split);
            }
            ParamOp::Case { upper, all } => {
                let v = val.unwrap_or_default();
                let (pat, active) = match arg {
                    Some(a) => self.expand_pattern(a, out, io).await,
                    None => (Vec::new(), Vec::new()),
                };
                let mut s = String::new();
                for (k, c) in v.chars().enumerate() {
                    let pick = (all || k == 0) && {
                        if pat.is_empty() {
                            true
                        } else {
                            let mut buf = [0u8; 4];
                            super::engine::fnmatch(
                                &pat,
                                &active,
                                c.encode_utf8(&mut buf).as_bytes(),
                            )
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
                Self::emit(f, s.as_bytes(), quoted, split);
            }
            ParamOp::Indirect => {
                let target = val.unwrap_or_default();
                if target.is_empty()
                    || !valid_name(target.as_bytes()) && target.parse::<usize>().is_err()
                {
                    let mut x = BTreeMap::new();
                    x.insert("name", Value::from(target));
                    self.expansion_error("bad_substitution", x, out).await;
                    return;
                }
                if let Some(v) = self.lookup(&target) {
                    Self::emit(f, v.as_bytes(), quoted, split);
                }
            }
        }
    }
}

/// `${v#p}`, `${v##p}`, `${v%p}`, `${v%%p}`.
fn trim(v: &[u8], pat: &[u8], active: &[bool], prefix: bool, longest: bool) -> Vec<u8> {
    let n = v.len();
    let mut steps = PATTERN_STEPS;
    let cuts: Box<dyn Iterator<Item = usize>> = match (prefix, longest) {
        (true, false) => Box::new(0..=n),
        (true, true) => Box::new((0..=n).rev()),
        (false, false) => Box::new((0..=n).rev()),
        (false, true) => Box::new(0..=n),
    };
    for k in cuts {
        if steps == 0 {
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
        if pmatch(pat, active, part, &mut steps) {
            return rest.to_vec();
        }
    }
    v.to_vec()
}

/// `${v/p/r}` and its variants: the longest match at each position.
fn replace(
    v: &[u8],
    pat: &[u8],
    active: &[bool],
    rep: &[u8],
    all: bool,
    anchor: Anchor,
) -> Vec<u8> {
    if pat.is_empty() {
        return v.to_vec();
    }
    let n = v.len();
    let mut steps = PATTERN_STEPS;
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut replaced = false;
    while i <= n {
        if steps == 0 || (replaced && !all) || (anchor == Anchor::Start && i > 0) {
            break;
        }
        let mut found = None;
        let ends: Box<dyn Iterator<Item = usize>> = match anchor {
            Anchor::End => Box::new(std::iter::once(n)),
            _ => Box::new((i..=n).rev()),
        };
        for j in ends {
            if j < i {
                continue;
            }
            if pmatch(pat, active, v.get(i..j).unwrap_or_default(), &mut steps) {
                found = Some(j);
                break;
            }
        }
        match found {
            Some(j) if j > i || anchor != Anchor::Anywhere => {
                out.extend_from_slice(rep);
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
        out.extend_from_slice(rest);
    }
    out
}
