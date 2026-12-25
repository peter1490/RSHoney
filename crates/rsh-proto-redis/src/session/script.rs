//! Scripts and functions. With `data_types.lua` they are compiled and run by [`crate::lua`];
//! without it, the decoy answers one `return` of a literal, of an argument or of a single
//! command, the refusals a sandbox gives, and libraries whose functions return a constant.
//!
//! A script takes processor time, so it takes a turn: a share of the machine runs scripts at
//! once, whatever the number of clients, and the runtime's worker is freed while one runs.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use rsh_base::Env;
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::{Semaphore, SemaphorePermit};

use super::server::Prop;
use super::{Done, Reply, Session, arg, arity_ok, bulk, has_flag, parse_int, upper};
use crate::data_types::{CoreSpec, FunctionTexts, LuaSpec};
use crate::dump::FunctionEntry;
use crate::events::{AnomalyKind, Outcome, RedisEventKind};
use crate::lua::{self, LoadFailure, Refusal};
use crate::persona::{RedisPersona, ReplySpec};
use crate::resp::{self, Value};
use crate::state::{FunctionLibrary, LibraryFunction};

/// Scripts that run at once, in the whole process: half of the processors.
static TURNS: LazyLock<Semaphore> = LazyLock::new(|| {
    let processors = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    Semaphore::new((processors / 2).max(1))
});

/// Whether a command runs a script.
pub(super) fn runs_script(canon: &str) -> bool {
    matches!(
        canon,
        "eval" | "eval_ro" | "evalsha" | "evalsha_ro" | "fcall" | "fcall_ro" | "function"
    )
}

/// The turn a script waits for, first come first served. The semaphore is never closed.
pub(super) async fn turn() -> Option<SemaphorePermit<'static>> {
    TURNS.acquire().await.ok()
}

/// Runs `f` where it keeps no other task waiting: a runtime of several threads hands the
/// other tasks of this worker over first. Connections are not to be served from inside a
/// `LocalSet`.
pub(super) fn off_worker<T>(f: impl FnOnce() -> T) -> T {
    match Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(f),
        _ => f(),
    }
}

/// Longest script or library that is read.
const MAX_SCRIPT: usize = 4096;
const MAX_TOKENS: usize = 512;
const MAX_DEPTH: usize = 8;
/// Libraries one scope keeps.
const MAX_LIBRARIES: usize = 16;
/// Functions of one library.
const MAX_FUNCTIONS: usize = 32;
/// Longest script that is compiled.
pub(super) const MAX_SOURCE: usize = 64 * 1024;
/// Commands one script runs.
const MAX_CALLS: u32 = 1000;

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Str(Vec<u8>),
    Num(String),
    Punct(u8),
}

fn tokens(src: &[u8]) -> Option<Vec<Tok>> {
    if src.len() > MAX_SCRIPT {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&c) = src.get(i) {
        if out.len() > MAX_TOKENS {
            return None;
        }
        match c {
            c if c.is_ascii_whitespace() => i += 1,
            b'-' if src.get(i + 1) == Some(&b'-') => {
                while src.get(i).is_some_and(|&c| c != b'\n') {
                    i += 1;
                }
            }
            b'\'' | b'"' => {
                let mut s = Vec::new();
                i += 1;
                loop {
                    let &d = src.get(i)?;
                    i += 1;
                    if d == c {
                        break;
                    }
                    if d == b'\n' {
                        return None;
                    }
                    if d != b'\\' {
                        s.push(d);
                        continue;
                    }
                    let &e = src.get(i)?;
                    i += 1;
                    s.push(match e {
                        b'n' => b'\n',
                        b't' => b'\t',
                        b'r' => b'\r',
                        b'\\' | b'\'' | b'"' => e,
                        _ => return None,
                    });
                }
                out.push(Tok::Str(s));
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while src
                    .get(i)
                    .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'_')
                {
                    i += 1;
                }
                let word = src.get(start..i)?;
                out.push(Tok::Ident(String::from_utf8_lossy(word).into_owned()));
            }
            c if c.is_ascii_digit() => {
                let start = i;
                while src
                    .get(i)
                    .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'.')
                {
                    i += 1;
                }
                let word = src.get(start..i)?;
                out.push(Tok::Num(String::from_utf8_lossy(word).into_owned()));
            }
            _ => {
                out.push(Tok::Punct(c));
                i += 1;
            }
        }
    }
    Some(out)
}

#[derive(Clone, Debug, PartialEq)]
enum Expr {
    Int(i64),
    Str(Vec<u8>),
    Bool(bool),
    Nil,
    /// `KEYS` or `ARGV`, whole.
    All {
        keys: bool,
    },
    /// `KEYS[i]` or `ARGV[i]`.
    At {
        keys: bool,
        index: i64,
    },
    /// `#KEYS` or `#ARGV`.
    Count {
        keys: bool,
    },
    Table(Vec<Expr>),
    Status(Vec<u8>),
    Error(Vec<u8>),
    /// `redis.error_reply`, which names a code when the text has none.
    ErrorReply(Vec<u8>),
    Call {
        protected: bool,
        args: Vec<Expr>,
    },
    /// `os.clock()`.
    Clock,
}

struct Parser<'a> {
    t: &'a [Tok],
    i: usize,
}

impl Parser<'_> {
    fn next(&mut self) -> Option<&Tok> {
        let t = self.t.get(self.i);
        self.i += 1;
        t
    }

    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i)
    }

    fn eat(&mut self, p: u8) -> bool {
        let yes = self.peek() == Some(&Tok::Punct(p));
        if yes {
            self.i += 1;
        }
        yes
    }

    fn word(&mut self, w: &str) -> bool {
        let yes = matches!(self.peek(), Some(Tok::Ident(s)) if s == w);
        if yes {
            self.i += 1;
        }
        yes
    }

    fn string(&mut self) -> Option<Vec<u8>> {
        match self.next()? {
            Tok::Str(s) => Some(s.clone()),
            _ => None,
        }
    }

    fn list(&mut self, close: u8, depth: usize) -> Option<Vec<Expr>> {
        let mut out = Vec::new();
        loop {
            if self.eat(close) {
                return Some(out);
            }
            out.push(self.expr(depth)?);
            if !self.eat(b',') {
                return self.eat(close).then_some(out);
            }
        }
    }

    fn expr(&mut self, depth: usize) -> Option<Expr> {
        let depth = depth.checked_sub(1)?;
        Some(match self.next()?.clone() {
            Tok::Str(s) => Expr::Str(s),
            Tok::Num(n) => Expr::Int(number(&n)?),
            Tok::Punct(b'-') => match self.next()? {
                Tok::Num(n) => Expr::Int(number(n)?.checked_neg()?),
                _ => return None,
            },
            Tok::Punct(b'#') => match self.next()? {
                Tok::Ident(s) if s == "KEYS" => Expr::Count { keys: true },
                Tok::Ident(s) if s == "ARGV" => Expr::Count { keys: false },
                _ => return None,
            },
            Tok::Punct(b'{') => {
                let field = match (self.peek(), self.t.get(self.i + 1)) {
                    (Some(Tok::Ident(k)), Some(Tok::Punct(b'='))) if k == "ok" || k == "err" => {
                        Some(k == "ok")
                    }
                    _ => None,
                };
                match field {
                    Some(ok) => {
                        self.i += 2;
                        let s = self.string()?;
                        if !self.eat(b'}') {
                            return None;
                        }
                        if ok { Expr::Status(s) } else { Expr::Error(s) }
                    }
                    None => Expr::Table(self.list(b'}', depth)?),
                }
            }
            Tok::Ident(s) => match s.as_str() {
                "true" => Expr::Bool(true),
                "false" => Expr::Bool(false),
                "nil" => Expr::Nil,
                "KEYS" | "ARGV" => {
                    let keys = s == "KEYS";
                    if !self.eat(b'[') {
                        return Some(Expr::All { keys });
                    }
                    let index = match self.next()? {
                        Tok::Num(n) => number(n)?,
                        _ => return None,
                    };
                    if !self.eat(b']') {
                        return None;
                    }
                    Expr::At { keys, index }
                }
                "os" => {
                    let clock =
                        self.eat(b'.') && self.word("clock") && self.eat(b'(') && self.eat(b')');
                    if !clock {
                        return None;
                    }
                    Expr::Clock
                }
                "redis" => {
                    if !self.eat(b'.') {
                        return None;
                    }
                    let method = match self.next()? {
                        Tok::Ident(m) => m.clone(),
                        _ => return None,
                    };
                    if !self.eat(b'(') {
                        return None;
                    }
                    match method.as_str() {
                        "call" | "pcall" => Expr::Call {
                            protected: method == "pcall",
                            args: self.list(b')', depth)?,
                        },
                        "status_reply" | "error_reply" => {
                            let s = self.string()?;
                            if !self.eat(b')') {
                                return None;
                            }
                            if method == "status_reply" {
                                Expr::Status(s)
                            } else {
                                Expr::ErrorReply(s)
                            }
                        }
                        _ => return None,
                    }
                }
                _ => return None,
            },
            Tok::Punct(_) => return None,
        })
    }
}

/// A Lua number as the reply shows it: truncated towards zero.
fn number(s: &str) -> Option<i64> {
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    if !frac.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    whole.parse().ok()
}

/// The value of a script of one statement.
fn parse_script(t: &[Tok]) -> Option<(bool, Expr)> {
    let mut p = Parser { t, i: 0 };
    let returns = p.word("return");
    if returns && p.peek().is_none() {
        return Some((true, Expr::Nil));
    }
    let e = p.expr(MAX_DEPTH)?;
    let _ = p.eat(b';');
    (p.peek().is_none() && (returns || matches!(e, Expr::Call { .. }))).then_some((returns, e))
}

/// The global a one-statement script reaches for and the sandbox does not have: `Ok` a missing
/// global, `Err` a missing field of `os`.
fn sandbox_refusal(t: &[Tok]) -> Option<Result<String, String>> {
    let rest = match t {
        [Tok::Ident(r), rest @ ..] if r == "return" => rest,
        [Tok::Ident(l), Tok::Ident(_), Tok::Punct(b'='), rest @ ..] if l == "local" => rest,
        _ => return None,
    };
    let (first, next) = match rest {
        [Tok::Ident(first), next @ ..] => (first.as_str(), next),
        _ => return None,
    };
    match first {
        "io" | "package" | "debug"
            if matches!(next.first(), None | Some(Tok::Punct(b'.' | b';' | b'['))) =>
        {
            Some(Ok(first.to_owned()))
        }
        "require" | "dofile" if matches!(next.first(), Some(Tok::Punct(b'(') | Tok::Str(_))) => {
            Some(Ok(first.to_owned()))
        }
        "os" => match next {
            [Tok::Punct(b'.'), Tok::Ident(field), Tok::Punct(b'('), ..] if field != "clock" => {
                Some(Err(field.clone()))
            }
            _ => None,
        },
        _ => None,
    }
}

/// What a literal converts to; `None`: not a constant of this small kind.
fn convert(e: &Expr, keys: &[Bytes], argv: &[Bytes]) -> Option<Value> {
    let list = |k: bool| if k { keys } else { argv };
    let at = |k: bool, i: i64| {
        usize::try_from(i)
            .ok()
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| list(k).get(i))
    };
    let line = |s: &[u8]| (!s.iter().any(|&c| c == b'\r' || c == b'\n')).then(|| s.to_vec());
    Some(match e {
        Expr::Int(n) => Value::Integer(*n),
        Expr::Str(s) => Value::Bulk(Bytes::from(s.clone())),
        Expr::Bool(true) => Value::Integer(1),
        Expr::Bool(false) | Expr::Nil => Value::NullBulk,
        Expr::All { keys } => Value::Array(list(*keys).iter().cloned().map(Value::Bulk).collect()),
        Expr::At { keys, index } => {
            at(*keys, *index).map_or(Value::NullBulk, |v| Value::Bulk(v.clone()))
        }
        Expr::Count { keys } => {
            Value::Integer(i64::try_from(list(*keys).len()).unwrap_or(i64::MAX))
        }
        Expr::Table(items) => {
            let mut out = Vec::new();
            for item in items {
                // An array ends at its first nil.
                let nil = match item {
                    Expr::Nil => true,
                    Expr::At { keys, index } => at(*keys, *index).is_none(),
                    _ => false,
                };
                if nil {
                    break;
                }
                out.push(convert(item, keys, argv)?);
            }
            Value::Array(out)
        }
        Expr::Status(s) => Value::Simple(Bytes::from(line(s)?)),
        Expr::Error(s) => Value::Error(Bytes::from(line(s)?)),
        Expr::ErrorReply(s) => {
            let s = line(s)?;
            if s.contains(&b' ') || s.starts_with(b"-") {
                return None;
            }
            Value::Error(Bytes::from([b"ERR ".as_slice(), &s].concat()))
        }
        Expr::Clock => Value::Integer(0),
        Expr::Call { .. } => return None,
    })
}

/// Why a library is not loaded.
#[derive(Debug, PartialEq)]
enum LoadError {
    NoMetadata,
    BadMetadata,
    UnknownMetadata(String),
    NameTwice,
    NoName,
    Engine(String),
    NameChars,
    NoFunctions,
    /// A library of that name is loaded and `REPLACE` was not given.
    Exists(String),
    /// The whole text of the error.
    Text(Vec<u8>),
}

/// The metadata of a library: its name and the code below the first line.
fn metadata(code: &[u8]) -> Result<(String, &[u8]), LoadError> {
    if !code.starts_with(b"#!") {
        return Err(LoadError::NoMetadata);
    }
    let Some(eol) = code.iter().position(|&c| c == b'\n') else {
        return Err(LoadError::BadMetadata);
    };
    let (head, rest) = code.split_at(eol);
    // The line is split as an inline command is, quotes and escapes included.
    let Ok(words) = resp::split_args(head) else {
        return Err(LoadError::BadMetadata);
    };
    if head.contains(&0) {
        return Err(LoadError::BadMetadata);
    }
    let mut words = words.iter();
    let engine = words
        .next()
        .and_then(|w| w.get(2..))
        .map(super::lossy)
        .unwrap_or_default();
    let mut name: Option<&[u8]> = None;
    for word in words {
        match word.split_at_checked(5) {
            Some((key, value)) if key.eq_ignore_ascii_case(b"name=") => {
                if name.replace(value).is_some() {
                    return Err(LoadError::NameTwice);
                }
            }
            _ => return Err(LoadError::UnknownMetadata(super::lossy(word))),
        }
    }
    let Some(name) = name else {
        return Err(LoadError::NoName);
    };
    if name.is_empty() || !name.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_') {
        return Err(LoadError::NameChars);
    }
    if !engine.eq_ignore_ascii_case("lua") {
        return Err(LoadError::Engine(engine));
    }
    Ok((super::lossy(name), rest))
}

/// A function of `library` that one of `others` registers as well.
fn shared_function<'a>(
    others: &[FunctionLibrary],
    library: &'a FunctionLibrary,
) -> Option<&'a str> {
    library
        .functions
        .iter()
        .find(|f| {
            others
                .iter()
                .any(|l| l.functions.iter().any(|g| g.name == f.name))
        })
        .map(|f| f.name.as_str())
}

/// Reads a library; `Ok(None)`: code beyond what is read.
fn parse_library(code: &[u8]) -> Result<Option<FunctionLibrary>, LoadError> {
    let (name, rest) = metadata(code)?;
    let Ok(text) = std::str::from_utf8(code) else {
        return Ok(None);
    };
    let Some(t) = tokens(rest) else {
        return Ok(None);
    };
    let mut p = Parser { t: &t, i: 0 };
    let mut functions: Vec<LibraryFunction> = Vec::new();
    while p.peek().is_some() {
        if !(p.word("redis") && p.eat(b'.') && p.word("register_function")) {
            // A library that registers nothing at all.
            let plain = !t.contains(&Tok::Ident("register_function".to_owned()));
            return if plain && parse_script(&t).is_some() {
                Err(LoadError::NoFunctions)
            } else {
                Ok(None)
            };
        }
        let Some(f) = parse_registration(&mut p) else {
            return Ok(None);
        };
        if functions.len() >= MAX_FUNCTIONS || functions.iter().any(|g| g.name == f.name) {
            return Ok(None);
        }
        functions.push(f);
        let _ = p.eat(b';');
    }
    if functions.is_empty() {
        return Err(LoadError::NoFunctions);
    }
    Ok(Some(FunctionLibrary {
        name,
        code: text.to_owned(),
        functions,
    }))
}

/// `function(…) return LITERAL end`; the literal's source is kept as its tokens print.
fn parse_callback(p: &mut Parser<'_>) -> Option<String> {
    if !(p.word("function") && p.eat(b'(')) {
        return None;
    }
    while !p.eat(b')') {
        p.next()?;
    }
    if !p.word("return") {
        return None;
    }
    let start = p.i;
    let value = p.expr(MAX_DEPTH)?;
    let end = p.i;
    convert(&value, &[], &[])?;
    if matches!(
        value,
        Expr::All { .. } | Expr::At { .. } | Expr::Count { .. }
    ) {
        return None;
    }
    let source = print(p.t.get(start..end)?)?;
    p.word("end").then_some(source)
}

/// Tokens as source text again.
fn print(t: &[Tok]) -> Option<String> {
    let mut out = String::new();
    for tok in t {
        match tok {
            Tok::Ident(s) | Tok::Num(s) => out.push_str(s),
            Tok::Str(s) => {
                let s = std::str::from_utf8(s).ok()?;
                out.push('\'');
                for c in s.chars() {
                    match c {
                        '\n' => out.push_str("\\n"),
                        '\r' => out.push_str("\\r"),
                        '\t' => out.push_str("\\t"),
                        '\'' | '\\' => {
                            out.push('\\');
                            out.push(c);
                        }
                        c => out.push(c),
                    }
                }
                out.push('\'');
            }
            Tok::Punct(c) => out.push(char::from(*c)),
        }
        out.push(' ');
    }
    Some(out)
}

fn parse_registration(p: &mut Parser<'_>) -> Option<LibraryFunction> {
    if p.eat(b'(') {
        let name = String::from_utf8(p.string()?).ok()?;
        if !p.eat(b',') {
            return None;
        }
        let returns = parse_callback(p)?;
        return p.eat(b')').then_some(LibraryFunction {
            name,
            returns,
            ..LibraryFunction::default()
        });
    }
    if !p.eat(b'{') {
        return None;
    }
    let mut f = LibraryFunction::default();
    let mut callback = false;
    while !p.eat(b'}') {
        let key = match p.next()? {
            Tok::Ident(k) => k.clone(),
            _ => return None,
        };
        if !p.eat(b'=') {
            return None;
        }
        match key.as_str() {
            "function_name" => f.name = String::from_utf8(p.string()?).ok()?,
            "description" => f.description = Some(String::from_utf8(p.string()?).ok()?),
            "callback" => {
                f.returns = parse_callback(p)?;
                callback = true;
            }
            "flags" => {
                if !p.eat(b'{') {
                    return None;
                }
                while !p.eat(b'}') {
                    let flag = String::from_utf8(p.string()?).ok()?;
                    let known = [
                        "no-writes",
                        "allow-oom",
                        "allow-stale",
                        "no-cluster",
                        "allow-cross-slot-keys",
                    ];
                    if !known.contains(&flag.as_str()) || f.flags.len() >= known.len() {
                        return None;
                    }
                    f.flags.push(flag);
                    let _ = p.eat(b',');
                }
            }
            _ => return None,
        }
        let _ = p.eat(b',');
    }
    (!f.name.is_empty() && callback).then_some(f)
}

impl Session {
    fn script_error(
        &mut self,
        spec: &ReplySpec,
        canon: &str,
        args: &[Bytes],
        name: &str,
        sha: &str,
    ) -> Done {
        let vars = vec![("arg", name.to_owned()), ("arg2", sha.to_owned())];
        Done::reply(self.err_with(spec, canon, args, vars))
    }

    /// Runs a script the decoy can answer; `None`: it cannot.
    pub(super) fn run_script(
        &mut self,
        canon: &str,
        args: &[Bytes],
        sha: &str,
        body: &[u8],
    ) -> Option<Done> {
        let p = std::sync::Arc::clone(&self.p);
        let c = p.data_types.core.as_deref()?;
        let nk = usize::try_from(parse_int(arg(args, 2))?).ok()?;
        let rest = args.get(3..)?;
        let (keys, argv) = (rest.get(..nk)?, rest.get(nk..)?);
        if let Some(spec) = p.data_types.lua.as_deref() {
            return self.run_lua(spec, c, canon, [keys, argv], sha, body);
        }
        let t = tokens(body)?;
        let readonly = canon.ends_with("_ro");
        if let Some(refused) = sandbox_refusal(&t) {
            let (spec, name) = match &refused {
                Ok(global) => (&c.script_global, global),
                Err(field) => (&c.script_field, field),
            };
            return Some(self.script_error(spec, canon, args, name, sha));
        }
        let (returns, value) = parse_script(&t)?;
        let Expr::Call {
            protected,
            args: call,
        } = value
        else {
            let v = convert(&value, keys, argv)?;
            self.prop = Prop::Nothing;
            return Some(Done::reply(Reply::V(v)));
        };
        if call.is_empty() {
            return Some(self.script_error(&c.script_no_arguments, canon, args, "", sha));
        }
        let mut inner = Vec::with_capacity(call.len());
        for e in &call {
            inner.push(match convert(e, keys, argv)? {
                Value::Bulk(b) => b,
                Value::Integer(n) => Bytes::from(n.to_string()),
                _ => return None,
            });
        }
        let name = upper(arg(&inner, 0));
        let Some(spec) = Self::resolve(&p, &name) else {
            if protected {
                let done = self.script_error(&c.script_unknown_command_pcall, canon, args, "", sha);
                return Some(if returns {
                    done
                } else {
                    Done::reply(Reply::V(Value::NullBulk))
                });
            }
            return Some(self.script_error(&c.script_unknown_command, canon, args, "", sha));
        };
        let command = spec.name.to_ascii_lowercase();
        let flags = spec.flags.clone();
        if !arity_ok(spec.arity, inner.len()) {
            return Some(self.script_error(&c.script_wrong_arguments, canon, args, "", sha));
        }
        if has_flag(&flags, "noscript") {
            return Some(self.script_error(&c.script_not_allowed, canon, args, "", sha));
        }
        // Nothing that blocks, reaches out or manages the server runs from here.
        if has_flag(&flags, "blocking") || has_flag(&flags, "admin") || has_flag(&flags, "module") {
            return None;
        }
        if readonly && has_flag(&flags, "write") {
            return Some(self.script_error(&c.script_write_ro, canon, args, "", sha));
        }
        // What a refused user's script is told is not captured on this path.
        if Self::full_name(&p, &inner)
            .is_some_and(|full| self.acl_denial(&full, &flags, &inner).is_some())
        {
            return None;
        }
        // A script talks to the server in RESP2 whatever the client speaks.
        let proto = std::mem::replace(&mut self.proto, 2);
        self.prop = Prop::AsSent;
        let done = self.exec_sync(&command, &inner);
        self.proto = proto;
        self.prop = match std::mem::take(&mut self.prop) {
            Prop::AsSent if has_flag(&flags, "write") => Prop::Instead(vec![inner]),
            Prop::Instead(cmds) => Prop::Instead(cmds),
            _ => Prop::Nothing,
        };
        // How an error of the command reaches the client through `call` is not captured.
        if done.miss || done.end.is_some() || done.replies.len() != 1 {
            return None;
        }
        if !protected && matches!(done.outcome, Outcome::Error { .. }) {
            return None;
        }
        Some(if returns {
            Done {
                replies: done.replies,
                outcome: done.outcome,
                end: None,
                miss: false,
            }
        } else {
            Done::reply(Reply::V(Value::NullBulk))
        })
    }

    /// What one script may use. The deadline is its own, or the one the scripts of a
    /// transaction share when that comes first.
    fn lua_limits<'e>(&self, env: &'e dyn Env) -> lua::Limits<'e> {
        let own = env
            .monotonic()
            .saturating_add(Duration::from_millis(self.p.limits.max_script_ms));
        lua::Limits {
            steps: self.p.limits.max_script_steps,
            memory: self.p.limits.max_script_memory,
            clock: Some(lua::Clock {
                env,
                until: self.script_until.map_or(own, |shared| own.min(shared)),
            }),
        }
    }

    /// The error of a script the server does not take: its first line or a syntax error.
    pub(super) fn script_refusal(&self, body: &[u8]) -> Option<Reply> {
        let p = Arc::clone(&self.p);
        let spec = p.data_types.lua.as_deref()?;
        match prepare(spec, body) {
            Err(Some(text)) => Some(Reply::V(Value::Error(Bytes::from(text)))),
            _ => None,
        }
    }

    fn run_lua(
        &mut self,
        spec: &LuaSpec,
        c: &CoreSpec,
        canon: &str,
        arguments: [&[Bytes]; 2],
        sha: &str,
        body: &[u8],
    ) -> Option<Done> {
        let (code, flags) = match prepare(spec, body) {
            Ok(p) => p,
            Err(Some(text)) => {
                self.prop = Prop::Nothing;
                return Some(Done::reply(Reply::V(Value::Error(Bytes::from(text)))));
            }
            Err(None) => return None,
        };
        let read_only_command = canon.ends_with("_ro");
        let no_writes = flags
            .as_ref()
            .is_some_and(|f| f.iter().any(|x| x == "no-writes"));
        // A script that declares its flags and may write is not run by the `_RO` commands.
        if read_only_command && flags.is_some() && !no_writes {
            return Some(Done::reply(self.err(&c.function_write_ro, canon, &[])));
        }
        let env = Arc::clone(&self.env);
        let limits = self.lua_limits(env.as_ref());
        let (outcome, writes) = self.hosted(read_only_command || no_writes, |host| {
            lua::run(spec, host, limits, code, arguments, sha)
        });
        self.prop = propagation(writes);
        answer(outcome)
    }

    /// Runs `f` with a host that executes commands on this session; also the writes it made.
    fn hosted<T>(
        &mut self,
        read_only: bool,
        f: impl FnOnce(&mut (dyn lua::Host + Send)) -> T,
    ) -> (T, Vec<Vec<Bytes>>) {
        let db = self.db;
        let persona = Arc::clone(&self.p);
        let mut host = ScriptHost {
            session: self,
            p: persona,
            read_only,
            calls: 0,
            writes: Vec::new(),
        };
        let out = f(&mut host);
        let writes = host.writes;
        // `SELECT` in a script lasts as long as the script.
        self.db = db;
        (out, writes)
    }

    fn libraries(&self) -> Vec<FunctionLibrary> {
        self.with_state(|s| s.functions.clone())
    }

    /// `FUNCTION LOAD`, `LIST`, `DELETE`, `FLUSH`, `STATS` and `KILL`.
    pub(super) fn function(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let sub = upper(arg(args, 1));
        Some(match sub.as_str() {
            "LOAD" => self.function_load(c, canon, args)?,
            "LIST" => {
                let (mut pattern, mut with_code) = (None, false);
                let mut i = 2;
                while i < args.len() {
                    match upper(arg(args, i)).as_str() {
                        "WITHCODE" if !with_code => with_code = true,
                        "LIBRARYNAME" if pattern.is_none() && i + 1 < args.len() => {
                            pattern = args.get(i + 1);
                            i += 1;
                        }
                        word => {
                            let spec = c.script_arguments.as_ref()?;
                            let refused = if word == "LIBRARYNAME" && pattern.is_none() {
                                &spec.library_name
                            } else {
                                &spec.unknown_argument
                            };
                            let typed = super::lossy(arg(args, i));
                            return Some(self.core_reply(refused, canon, args, &[&typed]));
                        }
                    }
                    i += 1;
                }
                let key = |s: &'static str| Value::Bulk(Bytes::from_static(s.as_bytes()));
                let text = |s: &str| Value::Bulk(Bytes::from(s.to_owned()));
                let libs = self
                    .libraries()
                    .iter()
                    .rev()
                    .filter(|l| {
                        pattern.is_none_or(|p| {
                            crate::keyspace::glob_match(p, l.name.as_bytes(), false)
                        })
                    })
                    .map(|l| {
                        let functions = l
                            .functions
                            .iter()
                            .map(|f| {
                                Value::Map(vec![
                                    (key("name"), text(&f.name)),
                                    (
                                        key("description"),
                                        f.description.as_deref().map_or(Value::NullBulk, text),
                                    ),
                                    (
                                        key("flags"),
                                        Value::Set(
                                            f.flags
                                                .iter()
                                                .map(|x| Value::Simple(Bytes::from(x.clone())))
                                                .collect(),
                                        ),
                                    ),
                                ])
                            })
                            .collect();
                        let mut entry = vec![
                            (key("library_name"), text(&l.name)),
                            (key("engine"), key("LUA")),
                            (key("functions"), Value::Array(functions)),
                        ];
                        if with_code {
                            entry.push((key("library_code"), text(&l.code)));
                        }
                        Value::Map(entry)
                    })
                    .collect();
                Done::reply(Reply::V(Value::Array(libs)))
            }
            "DELETE" if args.len() == 3 => {
                let name = arg(args, 2);
                let found = self.with_state(|s| {
                    let before = s.functions.len();
                    s.functions.retain(|l| l.name.as_bytes() != name);
                    s.functions.len() != before
                });
                if found {
                    Done::reply(self.ok())
                } else {
                    Done::reply(self.err(&c.library_not_found, canon, args))
                }
            }
            "FLUSH" => {
                let mode = arg(args, 2);
                if args.len() > 3 {
                    let typed = super::lossy(arg(args, 1));
                    let spec = c.script_arguments.as_ref()?;
                    return Some(self.core_reply(&spec.syntax, canon, args, &[&typed]));
                }
                if args.len() == 3
                    && !mode.eq_ignore_ascii_case(b"SYNC")
                    && !mode.eq_ignore_ascii_case(b"ASYNC")
                {
                    let spec = c.script_arguments.as_ref()?;
                    return Some(self.core_reply(&spec.flush_mode, canon, args, &[]));
                }
                self.with_state(|s| s.functions.clear());
                Done::reply(self.ok())
            }
            "KILL" if args.len() == 2 => Done::reply(self.err(&c.notbusy, canon, args)),
            // Without a library the recorded answer is the empty payload.
            "DUMP" if args.len() == 2 => {
                let libraries = self.libraries();
                let spec = c.dump.as_deref().filter(|_| !libraries.is_empty())?;
                let payload = self.function_payload(spec, &libraries);
                Done::reply(Reply::V(Value::Bulk(payload.into())))
            }
            "RESTORE" if args.len() > 4 => {
                let typed = super::lossy(arg(args, 1));
                let spec = c.script_arguments.as_ref()?;
                return Some(self.core_reply(&spec.syntax, canon, args, &[&typed]));
            }
            "RESTORE"
                if args.len() == 4
                    && ![&b"APPEND"[..], b"REPLACE", b"FLUSH"]
                        .iter()
                        .any(|p| arg(args, 3).eq_ignore_ascii_case(p)) =>
            {
                let spec = c.script_arguments.as_ref()?;
                Done::reply(self.err(&spec.restore_policy, canon, args))
            }
            "RESTORE" if args.len() >= 3 => {
                let payload = arg(args, 2);
                let checks = match c.dump.as_deref() {
                    Some(spec) => crate::dump::footer_checks(payload, spec.rdb_version),
                    None => crate::rdb::payload_checks(payload),
                };
                if checks {
                    self.function_restore(c, canon, args)?
                } else {
                    Done::reply(self.err(&c.restore_payload, canon, args))
                }
            }
            "STATS" if args.len() == 2 => {
                let libs = self.libraries();
                let count = |n: usize| Value::Integer(i64::try_from(n).unwrap_or(i64::MAX));
                let key = |s: &'static str| Value::Bulk(Bytes::from_static(s.as_bytes()));
                Done::reply(Reply::V(Value::Map(vec![
                    (key("running_script"), Value::NullBulk),
                    (
                        key("engines"),
                        Value::Map(vec![(
                            key("LUA"),
                            Value::Map(vec![
                                (key("libraries_count"), count(libs.len())),
                                (
                                    key("functions_count"),
                                    count(libs.iter().map(|l| l.functions.len()).sum()),
                                ),
                            ]),
                        )]),
                    ),
                ])))
            }
            _ => return None,
        })
    }

    fn function_load(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let replace = match args.len() {
            3 => false,
            4 if arg(args, 2).eq_ignore_ascii_case(b"REPLACE") => true,
            _ => return None,
        };
        let code = args.last()?.clone();
        let error = |s: &mut Self, spec: &ReplySpec, name: &str| {
            s.script_error(spec, canon, args, name, "")
        };
        let parsed = self.read_library(&code, replace);
        let done = match parsed {
            Err(e) => self.library_error(c, canon, args, e)?,
            Ok(None) => return None,
            Ok(Some(lib)) => {
                let max = self.p.limits.max_state_value;
                if code.len() > max {
                    self.anomaly(AnomalyKind::StateFull, "function library");
                    return None;
                }
                let name = lib.name.clone();
                let taken = self.with_state(|s| {
                    let exists = s.functions.iter().any(|l| l.name == lib.name);
                    if exists && !replace {
                        return Some(Err(None));
                    }
                    if let Some(f) = lib.functions.iter().find(|f| {
                        s.functions
                            .iter()
                            .filter(|l| l.name != lib.name)
                            .any(|l| l.functions.iter().any(|g| g.name == f.name))
                    }) {
                        return Some(Err(Some(f.name.clone())));
                    }
                    s.functions.retain(|l| l.name != lib.name);
                    if s.functions.len() >= MAX_LIBRARIES {
                        return None;
                    }
                    s.functions.push(lib);
                    Some(Ok(()))
                });
                match taken {
                    None => {
                        self.anomaly(AnomalyKind::StateFull, "function libraries");
                        return None;
                    }
                    Some(Err(None)) => error(self, &c.library_exists, &name),
                    Some(Err(Some(f))) => error(self, &c.function_exists, &f),
                    Some(Ok(())) => Done::reply(bulk(Bytes::from(name))),
                }
            }
        };
        let answered = !matches!(done.outcome, Outcome::Error { .. });
        self.emit_library("FUNCTION LOAD", args, &code, answered);
        Some(done)
    }

    /// Reads a library, by running its top level when the persona says how.
    fn read_library(
        &mut self,
        code: &[u8],
        replace: bool,
    ) -> Result<Option<FunctionLibrary>, LoadError> {
        let p = Arc::clone(&self.p);
        match p.data_types.lua.as_deref() {
            Some(spec) => self.load_library(spec, code, replace),
            None => parse_library(code),
        }
    }

    /// The reply for a library that is not loaded; `None`: the persona has no text for it.
    fn library_error(
        &mut self,
        c: &CoreSpec,
        canon: &str,
        args: &[Bytes],
        e: LoadError,
    ) -> Option<Done> {
        let texts = c.function_libraries.as_deref();
        let (spec, name) = match e {
            LoadError::NoMetadata => (&c.library_no_metadata, String::new()),
            LoadError::BadMetadata => (&texts?.invalid_metadata, String::new()),
            LoadError::UnknownMetadata(word) => (&texts?.unknown_metadata, word),
            LoadError::NameTwice => (&texts?.name_twice, String::new()),
            LoadError::NoName => (&c.library_no_name, String::new()),
            LoadError::Engine(e) => (&c.library_engine, e),
            LoadError::NameChars => (&c.library_name_chars, String::new()),
            LoadError::NoFunctions => (&c.no_functions, String::new()),
            LoadError::Exists(name) => (&c.library_exists, name),
            LoadError::Text(text) => {
                return Some(Done::reply(Reply::V(Value::Error(Bytes::from(text)))));
            }
        };
        Some(self.script_error(spec, canon, args, &name, ""))
    }

    /// `FUNCTION RESTORE` of a payload that checks: every library is read before any is
    /// stored, so a refused payload changes nothing. `None`: more than is read.
    fn function_restore(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let texts = c.function_libraries.as_deref()?;
        let max = self.p.limits.max_state_value;
        let entries = crate::dump::function_entries(
            arg(args, 2),
            max.saturating_mul(MAX_LIBRARIES),
            MAX_LIBRARIES,
        );
        let codes: Vec<Bytes> = entries
            .iter()
            .filter_map(|e| match e {
                FunctionEntry::Library(code) => Some(code.clone()),
                _ => None,
            })
            .collect();
        let done = self.restore_entries(c, texts, canon, args, entries)?;
        let answered = !matches!(done.outcome, Outcome::Error { .. });
        for code in &codes {
            self.emit_library("FUNCTION RESTORE", args, code, answered);
        }
        Some(done)
    }

    fn restore_entries(
        &mut self,
        c: &CoreSpec,
        texts: &FunctionTexts,
        canon: &str,
        args: &[Bytes],
        entries: Vec<FunctionEntry>,
    ) -> Option<Done> {
        let max = self.p.limits.max_state_value;
        let mut read: Vec<FunctionLibrary> = Vec::new();
        for entry in entries {
            let code = match entry {
                FunctionEntry::Library(code) => code,
                FunctionEntry::PreGa => {
                    return Some(self.script_error(&texts.pre_ga, canon, args, "", ""));
                }
                FunctionEntry::NotFunction => {
                    return Some(self.script_error(&texts.not_function, canon, args, "", ""));
                }
                FunctionEntry::Broken => {
                    return Some(self.script_error(&texts.bad_payload, canon, args, "", ""));
                }
            };
            if read.len() >= MAX_LIBRARIES || code.len() > max {
                self.anomaly(AnomalyKind::StateFull, "function libraries");
                return None;
            }
            let lib = match self.read_library(&code, true) {
                Err(e) => return self.library_error(c, canon, args, e),
                Ok(lib) => lib?,
            };
            if read.iter().any(|l| l.name == lib.name) {
                return Some(self.script_error(&c.library_exists, canon, args, &lib.name, ""));
            }
            if let Some(f) = shared_function(&read, &lib) {
                return Some(self.script_error(&c.function_exists, canon, args, f, ""));
            }
            read.push(lib);
        }
        let policy = upper(arg(args, 3));
        type Refused<'a> = (&'a ReplySpec, String);
        let taken: Option<Result<bool, Refused<'_>>> = self.with_state(|s| {
            let mut next = if policy == "FLUSH" {
                Vec::new()
            } else {
                s.functions.clone()
            };
            if policy == "REPLACE" {
                next.retain(|l| read.iter().all(|n| n.name != l.name));
            }
            if let Some(n) = read.iter().find(|n| next.iter().any(|l| l.name == n.name)) {
                return Some(Err((&texts.restore_exists, n.name.clone())));
            }
            if let Some(f) = read.iter().find_map(|n| shared_function(&next, n)) {
                return Some(Err((&c.function_exists, f.to_owned())));
            }
            next.append(&mut read);
            if next.len() > MAX_LIBRARIES {
                return Some(Ok(false));
            }
            s.functions = next;
            Some(Ok(true))
        });
        match taken? {
            Ok(true) => Some(Done::reply(self.ok())),
            Ok(false) => {
                self.anomaly(AnomalyKind::StateFull, "function libraries");
                None
            }
            Err((spec, name)) => Some(self.script_error(spec, canon, args, &name, "")),
        }
    }

    /// Reads a library by running its top level; `Ok(None)`: it is beyond what is run.
    fn load_library(
        &mut self,
        spec: &LuaSpec,
        code: &[u8],
        replace: bool,
    ) -> Result<Option<FunctionLibrary>, LoadError> {
        let (name, rest) = metadata(code)?;
        if !replace && self.libraries().iter().any(|l| l.name == name) {
            return Err(LoadError::Exists(name));
        }
        let (Ok(text), true) = (std::str::from_utf8(code), rest.len() <= MAX_SOURCE) else {
            return Ok(None);
        };
        let env = Arc::clone(&self.env);
        let limits = self.lua_limits(env.as_ref());
        let (loaded, _) = self.hosted(true, |host| lua::load(spec, host, limits, rest));
        let registered = match loaded {
            Ok(r) => r,
            Err(LoadFailure::Compile(fault)) => {
                return Err(LoadError::Text(lua::fill(
                    &spec.compile_function,
                    &[
                        ("line", fault.line.to_string().as_bytes()),
                        ("message", &lua::compile_message(spec, &fault)),
                    ],
                )));
            }
            Err(LoadFailure::Error(text)) => return Err(LoadError::Text(text)),
            Err(LoadFailure::Unsupported) => return Ok(None),
        };
        if registered.is_empty() {
            return Err(LoadError::NoFunctions);
        }
        let functions = registered
            .into_iter()
            .map(|r| LibraryFunction {
                name: r.name,
                description: r.description,
                flags: r.flags,
                ..LibraryFunction::default()
            })
            .collect();
        Ok(Some(FunctionLibrary {
            name,
            code: text.to_owned(),
            functions,
        }))
    }

    /// `FCALL` of a function of a library that is run.
    fn call_function(
        &mut self,
        spec: &LuaSpec,
        library: &FunctionLibrary,
        function: &LibraryFunction,
        arguments: [&[Bytes]; 2],
    ) -> Option<Done> {
        let (_, rest) = metadata(library.code.as_bytes()).ok()?;
        let read_only = function.flags.iter().any(|x| x == "no-writes");
        let env = Arc::clone(&self.env);
        let limits = self.lua_limits(env.as_ref());
        let (outcome, writes) = self.hosted(read_only, |host| {
            lua::call(spec, host, limits, rest, &function.name, arguments)
        });
        self.prop = propagation(writes);
        answer(outcome)
    }

    fn emit_library(&mut self, command: &str, args: &[Bytes], code: &[u8], answered: bool) {
        self.emit(RedisEventKind::Script {
            command: command.into(),
            sha1: Some(hex::encode(<sha1::Sha1 as sha1::Digest>::digest(code))),
            script: Some(self.rec(code)),
            numkeys: None,
            keys: vec![],
            args: self.rec_all(args.get(2..).unwrap_or(&[])),
            answered,
        });
    }

    /// `FCALL` and `FCALL_RO` of a loaded function.
    pub(super) fn fcall(&mut self, c: &CoreSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let p = std::sync::Arc::clone(&self.p);
        let name = arg(args, 1);
        let found = self.libraries().into_iter().find_map(|l| {
            let f = l.functions.iter().find(|f| f.name.as_bytes() == name)?;
            let f = f.clone();
            Some((l, f))
        });
        let done = match found {
            None => Some(Done::reply(self.err(&c.function_not_found, canon, args))),
            Some((library, f)) => match parse_int(arg(args, 2)) {
                None => Some(Done::reply(self.err(&c.bad_numkeys, canon, args))),
                Some(n) if n < 0 => Some(Done::reply(self.err(
                    &p.errors.numkeys_negative,
                    canon,
                    args,
                ))),
                Some(n) if usize::try_from(n).is_ok_and(|n| n > args.len().saturating_sub(3)) => {
                    Some(Done::reply(self.err(
                        &p.errors.numkeys_too_large,
                        canon,
                        args,
                    )))
                }
                Some(_) if canon == "fcall_ro" && !f.flags.iter().any(|x| x == "no-writes") => {
                    Some(Done::reply(self.err(&c.function_write_ro, canon, args)))
                }
                Some(n) => match p.data_types.lua.as_deref() {
                    Some(spec) => {
                        let rest = args.get(3..).unwrap_or(&[]);
                        let n = usize::try_from(n).unwrap_or(0).min(rest.len());
                        let (keys, argv) = rest.split_at(n);
                        self.call_function(spec, &library, &f, [keys, argv])
                    }
                    None => {
                        let t = tokens(f.returns.as_bytes())?;
                        let value = Parser { t: &t, i: 0 }.expr(MAX_DEPTH)?;
                        self.prop = Prop::Nothing;
                        Some(Done::reply(Reply::V(convert(&value, &[], &[])?)))
                    }
                },
            },
        };
        self.emit(RedisEventKind::Script {
            command: canon.to_ascii_uppercase(),
            sha1: None,
            script: Some(self.rec(name)),
            numkeys: parse_int(arg(args, 2)),
            keys: vec![],
            args: self.rec_all(args.get(2..).unwrap_or(&[])),
            answered: done.is_some(),
        });
        done
    }
}

/// What a script is compiled from, and its flags when its first line declares them.
type Prepared<'a> = (&'a [u8], Option<Vec<String>>);

/// Checks that a script loads. `Err(Some)` is the error it is refused with, `Err(None)`: it is
/// beyond what is read.
fn prepare<'a>(spec: &LuaSpec, body: &'a [u8]) -> Result<Prepared<'a>, Option<Vec<u8>>> {
    if body.len() > MAX_SOURCE {
        return Err(None);
    }
    let (mut code, mut flags) = (body, None);
    if body.starts_with(b"#!") {
        // The end of the first line is looked for as in a C string.
        let line = crate::persona::before_zero(body);
        let Some(eol) = line.iter().position(|&c| c == b'\n') else {
            return Err(Some(spec.shebang.invalid.clone().into_bytes()));
        };
        let (head, rest) = body.split_at(eol);
        // How the server unquotes this line is not reproduced.
        if head.iter().any(|&c| matches!(c, b'"' | b'\'' | b'\\')) {
            return Err(None);
        }
        code = rest;
        let mut words = head
            .split(|c| c.is_ascii_whitespace())
            .filter(|w| !w.is_empty());
        let engine = words.next().unwrap_or_default();
        if engine != b"#!lua" {
            return Err(Some(lua::fill(&spec.shebang.engine, &[("engine", engine)])));
        }
        let mut given = Vec::new();
        for word in words {
            let Some(list) = word.strip_prefix(b"flags=") else {
                return Err(Some(lua::fill(&spec.shebang.option, &[("option", word)])));
            };
            for flag in list.split(|&c| c == b',').filter(|f| !f.is_empty()) {
                let Some(known) = spec.flags.iter().find(|f| f.as_bytes() == flag) else {
                    return Err(Some(lua::fill(&spec.shebang.flag, &[("flag", flag)])));
                };
                if !given.contains(known) {
                    given.push(known.clone());
                }
            }
        }
        flags = Some(given);
    }
    match lua::check(code) {
        Ok(()) => Ok((code, flags)),
        Err(fault) => Err(Some(lua::fill(
            &spec.compile_script,
            &[
                ("line", fault.line.to_string().as_bytes()),
                ("message", &lua::compile_message(spec, &fault)),
            ],
        ))),
    }
}

/// What a replica is sent for the writes a script made.
fn propagation(writes: Vec<Vec<Bytes>>) -> Prop {
    if writes.is_empty() {
        Prop::Nothing
    } else {
        Prop::Instead(writes)
    }
}

/// The reply of a run; `None`: a miss.
fn answer(outcome: lua::Outcome) -> Option<Done> {
    match outcome {
        lua::Outcome::Reply(v) => Some(Done::reply(Reply::V(v))),
        lua::Outcome::Error(text) => Some(Done::reply(Reply::V(Value::Error(Bytes::from(text))))),
        lua::Outcome::Unsupported | lua::Outcome::Budget => None,
    }
}

/// Runs the commands of a script on its session.
struct ScriptHost<'a> {
    session: &'a mut Session,
    p: Arc<RedisPersona>,
    read_only: bool,
    calls: u32,
    writes: Vec<Vec<Bytes>>,
}

impl lua::Host for ScriptHost<'_> {
    fn random_state(&mut self) -> Option<u64> {
        self.session.with_state(|s| s.lua_random)
    }

    fn set_random_state(&mut self, state: u64) {
        self.session.with_state(|s| s.lua_random = Some(state));
    }

    fn allowed(&mut self, args: &[Bytes]) -> Result<bool, Refusal> {
        let p = Arc::clone(&self.p);
        let name = upper(arg(args, 0));
        let spec = Session::resolve(&p, &name).ok_or(Refusal::UnknownCommand)?;
        if !spec.subcommands.is_empty() && args.len() < 2 {
            return Err(Refusal::WrongArguments);
        }
        let full = Session::full_name(&p, args).ok_or(Refusal::UnknownCommand)?;
        let entry = p.table();
        let arity = entry
            .as_ref()
            .and_then(|t| t.by_name.get(&full))
            .and_then(|e| super::core::entry_int(e, 1))
            .unwrap_or(spec.arity);
        if !arity_ok(arity, args.len()) {
            return Err(Refusal::WrongArguments);
        }
        let flags = spec
            .subcommands
            .iter()
            .find(|s| s.name.as_bytes().eq_ignore_ascii_case(arg(args, 1)))
            .map_or(&spec.flags, |s| &s.flags);
        Ok(self.session.acl_denial(&full, flags, args).is_none())
    }

    fn call(&mut self, args: Vec<Bytes>) -> Result<Value, Refusal> {
        self.calls = self.calls.saturating_add(1);
        if self.calls > MAX_CALLS {
            return Err(Refusal::Unsupported);
        }
        let p = Arc::clone(&self.p);
        let name = upper(arg(&args, 0));
        let spec = Session::resolve(&p, &name).ok_or(Refusal::UnknownCommand)?;
        if !arity_ok(spec.arity, args.len()) {
            return Err(Refusal::WrongArguments);
        }
        // A subcommand its command does not have is a command the server does not have.
        if !spec.subcommands.is_empty()
            && args.len() > 1
            && !spec
                .subcommands
                .iter()
                .any(|s| s.name.as_bytes().eq_ignore_ascii_case(arg(&args, 1)))
        {
            return Err(Refusal::UnknownCommand);
        }
        let flags = spec
            .subcommands
            .iter()
            .find(|s| s.name.as_bytes().eq_ignore_ascii_case(arg(&args, 1)))
            .map_or(&spec.flags, |s| &s.flags);
        if has_flag(flags, "noscript") {
            return Err(Refusal::NotAllowed);
        }
        let write = has_flag(flags, "write");
        if self.read_only && write {
            return Err(Refusal::WriteReadOnly);
        }
        let session = &mut *self.session;
        if let Some(full) = Session::full_name(&p, &args)
            && let Some((user, denied)) = session.acl_denial(&full, flags, &args)
        {
            session.acl_log_denial(&user, &full, &denied, |w| &w.script);
            let Reply::V(Value::Error(text)) = session.acl_refusal(&user, &full, &denied) else {
                return Err(Refusal::Unsupported);
            };
            let message = text
                .iter()
                .position(|&c| c == b' ')
                .and_then(|i| text.get(i + 1..))
                .unwrap_or_default();
            let template = p.acl.as_ref().and_then(|a| a.denied.as_ref());
            let Some(template) = template else {
                return Err(Refusal::Unsupported);
            };
            return Ok(Value::Error(Bytes::from(lua::fill(
                &template.script,
                &[("message", message)],
            ))));
        }
        // What a full server says to a script is not captured.
        if session.over_maxmemory(flags) {
            return Err(Refusal::Unsupported);
        }
        if write && session.replica_of().is_some() {
            let Some(ro) = &p.data_types.readonly else {
                return Err(Refusal::Unsupported);
            };
            return match session.err(&ro.error, &spec.name.to_ascii_lowercase(), &args) {
                Reply::V(v) => Ok(v),
                Reply::Raw(_) => Err(Refusal::Unsupported),
            };
        }
        let command = spec.name.to_ascii_lowercase();
        // A script talks to the server in RESP2 whatever the client speaks.
        let proto = std::mem::replace(&mut session.proto, 2);
        session.prop = Prop::AsSent;
        // A command that would wait answers at once, as in a transaction.
        session.in_script = true;
        let done = session.exec_sync(&command, &args);
        session.in_script = false;
        session.proto = proto;
        session.log_slow(&command, &args, true, None);
        match std::mem::take(&mut session.prop) {
            Prop::AsSent if write => self.writes.push(args),
            Prop::Instead(cmds) => self.writes.extend(cmds),
            _ => {}
        }
        if done.miss || done.end.is_some() {
            return Err(Refusal::Unsupported);
        }
        let [reply] = done.replies.as_slice() else {
            return Err(Refusal::Unsupported);
        };
        let bytes = match reply {
            Reply::V(v) => v.clone().for_protocol(2).to_bytes(),
            Reply::Raw(b) => b.clone(),
        };
        let limits = resp::Limits {
            max_bulk_len: p.limits.max_script_memory,
            max_multibulk_len: p.limits.max_script_memory / 16,
            max_inline_len: p.limits.max_script_memory,
            max_depth: 16,
        };
        if bytes.len() > p.limits.max_script_memory {
            return Err(Refusal::Unsupported);
        }
        match resp::parse_value(&bytes, &limits) {
            Ok(Some((value, used))) if used == bytes.len() => Ok(value),
            _ => Err(Refusal::Unsupported),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn value(s: &str) -> Option<Value> {
        let t = tokens(s.as_bytes())?;
        let (_, e) = parse_script(&t)?;
        convert(&e, &[Bytes::from_static(b"k")], &[])
    }

    #[test]
    fn constants_and_their_limits() {
        assert_eq!(value("return 3.7"), Some(Value::Integer(3)));
        assert_eq!(
            value("return {1,nil,3}"),
            Some(Value::Array(vec![Value::Integer(1)]))
        );
        assert_eq!(
            value("return {KEYS[1],KEYS[2],1}"),
            Some(Value::Array(vec![Value::Bulk(Bytes::from_static(b"k"))]))
        );
        assert_eq!(value("return #ARGV;"), Some(Value::Integer(0)));
        assert_eq!(value("return 1 + 1"), None);
        assert_eq!(value("return loadstring('return 1')()"), None);
        assert_eq!(value("while true do end"), None);
        assert_eq!(
            value(&format!("return {}1{}", "{".repeat(20), "}".repeat(20))),
            None
        );
    }

    #[test]
    fn what_the_sandbox_lacks() {
        let refusal = |s: &str| sandbox_refusal(&tokens(s.as_bytes()).unwrap());
        assert_eq!(refusal("return require('os')"), Some(Ok("require".into())));
        assert_eq!(
            refusal("local x = io.open('/etc/passwd')"),
            Some(Ok("io".into()))
        );
        assert_eq!(
            refusal("return os.getenv('PATH')"),
            Some(Err("getenv".into()))
        );
        assert_eq!(refusal("return io"), Some(Ok("io".into())));
        assert_eq!(refusal("return os.clock()"), None);
        assert_eq!(refusal("return redis.call('get','io.x')"), None);
    }

    #[test]
    fn libraries_are_read_or_refused() {
        let load = |s: &str| parse_library(s.as_bytes()).map(|l| l.map(|l| l.functions.len()));
        assert_eq!(load("return 1"), Err(LoadError::NoMetadata));
        assert_eq!(load("#!lua\nreturn 1"), Err(LoadError::NoName));
        assert_eq!(
            load("#!js name=x\nreturn 1"),
            Err(LoadError::Engine("js".into()))
        );
        assert_eq!(load("#!lua name=l-4\n"), Err(LoadError::NameChars));
        assert_eq!(load("#!lua name=l3\nreturn 1"), Err(LoadError::NoFunctions));
        assert_eq!(
            load("#!lua name=l1\nredis.register_function('f1', function(k, a) return 1 end)"),
            Ok(Some(1))
        );
        assert_eq!(
            load(
                "#!lua name=l5\nredis.register_function{function_name='h', callback=function() return {1,'a'} end, flags={'no-writes'}}"
            ),
            Ok(Some(1))
        );
        assert_eq!(load("#!lua name=l6\nlocal x = 1"), Ok(None));
    }

    proptest! {
        #[test]
        fn reading_scripts_never_panics(s in proptest::collection::vec(any::<u8>(), 0..300)) {
            if let Some(t) = tokens(&s) {
                let _ = sandbox_refusal(&t);
                if let Some((_, e)) = parse_script(&t) {
                    let _ = convert(&e, &[], &[]);
                }
            }
            let _ = parse_library(&[b"#!lua name=a\n".as_slice(), &s].concat());
        }

        #[test]
        fn script_like_text_never_panics(s in "(return |local x = |redis\\.call\\(|redis\\.register_function|\\{|\\}|\\(|\\)|'a'|,|1|KEYS\\[|\\]|function|end| ){0,60}") {
            if let Some(t) = tokens(s.as_bytes()) {
                let _ = parse_script(&t);
            }
            let _ = parse_library(format!("#!lua name=a\n{s}").as_bytes());
        }
    }
}
