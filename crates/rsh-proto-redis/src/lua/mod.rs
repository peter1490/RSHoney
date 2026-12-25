//! The part of Lua 5.1 the scripts of the decoy are run with: the whole grammar, so that a
//! script that does not compile is refused as the reference refuses it, and an evaluator for
//! locals, control flow, functions and the library calls a script commonly makes. What the
//! sandbox has and this does not run makes the whole script a miss.
//!
//! Nothing here reaches the host: the only effect a script has is the commands it sends
//! through [`Host`], inside a budget of steps and of memory.

mod interp;
mod json;
mod lex;
mod pack;
mod parse;
mod pattern;
mod stdlib;
mod value;

use std::rc::Rc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::Env;

use crate::data_types::LuaSpec;
use crate::resp::Value;
use interp::{Fail, Interp, Run};
use parse::{Chunk, compile};
pub(crate) use parse::{Fault, Kind};
use value::{Table, Val, format_g};

/// The budget of one run.
#[derive(Clone, Copy)]
pub(crate) struct Limits<'a> {
    /// Statements and expressions evaluated, and the work charged as such.
    pub steps: u64,
    /// Bytes allocated.
    pub memory: usize,
    /// When the run has to end whatever it has used of the rest.
    pub clock: Option<Clock<'a>>,
}

/// A deadline on the monotonic clock of an environment.
#[derive(Clone, Copy)]
pub(crate) struct Clock<'a> {
    pub env: &'a dyn Env,
    pub until: Duration,
}

impl Clock<'_> {
    fn expired(self) -> bool {
        self.env.monotonic() >= self.until
    }
}

/// The parser and the evaluator recurse as deep as the script nests (200 levels, each several
/// frames), more than the stack of a server's worker takes: they run on a stack of their own.
const STACK: usize = 8 << 20;

/// `f` on a thread with that stack; `None` when no thread can be had.
fn on_own_stack<T: Send>(f: impl FnOnce() -> T + Send) -> Option<T> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(STACK)
            .spawn_scoped(scope, f)
            .ok()?
            .join()
            .ok()
    })
}

/// Whether `src` compiles, its first line being number 1.
pub(crate) fn check(src: &[u8]) -> Result<(), Fault> {
    on_own_stack(|| compile(src, 1).map(drop)).unwrap_or(Ok(()))
}

/// Why `redis.call` does not run a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    UnknownCommand,
    WrongArguments,
    NotAllowed,
    WriteReadOnly,
    /// Not run here: the whole script is a miss.
    Unsupported,
}

/// What a script's commands run on.
pub(crate) trait Host {
    /// The reply of one command, as RESP2 gives it.
    fn call(&mut self, args: Vec<Bytes>) -> Result<Value, Refusal>;
    /// Whether the connection's user may run this command (`redis.acl_check_cmd`).
    fn allowed(&mut self, args: &[Bytes]) -> Result<bool, Refusal>;
    /// The state of the generator of `math.random`, `None` as the server started.
    fn random_state(&mut self) -> Option<u64>;
    fn set_random_state(&mut self, state: u64);
}

/// How a run ended.
#[derive(Debug, PartialEq)]
pub(crate) enum Outcome {
    Reply(Value),
    /// The text of the error reply.
    Error(Vec<u8>),
    /// Something the reference would do that is not reproduced.
    Unsupported,
    /// The steps or the memory are used up.
    Budget,
}

/// `template` with every `{name}` of `values` replaced, once: what replaces them is not looked
/// at again.
pub(crate) fn fill(template: &str, values: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let (before, from) = rest.split_at(open);
        out.extend_from_slice(before.as_bytes());
        let inner = from.get(1..).unwrap_or("");
        let found = inner.find('}').and_then(|close| {
            let name = inner.get(..close)?;
            let value = values.iter().find(|(n, _)| *n == name)?.1;
            Some((value, inner.get(close + 1..)?))
        });
        match found {
            Some((value, after)) => {
                out.extend_from_slice(value);
                rest = after;
            }
            None => {
                out.push(b'{');
                rest = inner;
            }
        }
    }
    out.extend_from_slice(rest.as_bytes());
    out
}

/// The message of a script that does not compile, without the reply around it.
pub(crate) fn compile_message(spec: &LuaSpec, fault: &Fault) -> Vec<u8> {
    let c = &spec.compile;
    let text = |t: &str| t.as_bytes().to_vec();
    let message = match &fault.kind {
        Kind::Expected(token) => fill(&c.expected, &[("token", token.as_bytes())]),
        Kind::ExpectedToClose { what, who, line } => fill(
            &c.expected_to_close,
            &[
                ("token", what.as_bytes()),
                ("open", who.as_bytes()),
                ("line", line.to_string().as_bytes()),
            ],
        ),
        Kind::UnexpectedSymbol => text(&c.unexpected_symbol),
        Kind::Syntax => text(&c.syntax),
        Kind::NameOrDots => text(&c.name_or_dots),
        Kind::Ambiguous => text(&c.ambiguous),
        Kind::Arguments => text(&c.arguments),
        Kind::NoLoop => text(&c.no_loop),
        Kind::Vararg => text(&c.vararg),
        Kind::EqualsOrIn => text(&c.equals_or_in),
        Kind::Levels => text(&c.levels),
        Kind::Locals { line: 0 } => fill(&c.locals_main, &[("limit", b"200")]),
        Kind::Locals { line } => fill(
            &c.locals_function,
            &[("limit", b"200"), ("line", line.to_string().as_bytes())],
        ),
        Kind::UnfinishedString => text(&c.unfinished_string),
        Kind::UnfinishedLongString => text(&c.unfinished_long_string),
        Kind::UnfinishedLongComment => text(&c.unfinished_long_comment),
        Kind::MalformedNumber => text(&c.malformed_number),
        Kind::EscapeTooLarge => text(&c.escape_too_large),
        Kind::LongDelimiter => text(&c.long_delimiter),
    };
    match &fault.near {
        Some(token) => fill(&c.near, &[("message", &message), ("token", token)]),
        None => message,
    }
}

/// A function a library registered.
#[derive(Debug)]
pub(crate) struct Registration {
    pub name: String,
    pub description: Option<String>,
    pub flags: Vec<String>,
}

impl Interp<'_> {
    /// What `pcall` restores after an error.
    fn mark(&self) -> (u32, u32) {
        self.depths()
    }

    fn register_error(&mut self, text: &str) -> Fail {
        self.raise_reply(text)
    }

    /// `redis.register_function`.
    fn register(&mut self, values: Vec<Val>) -> Run<()> {
        let messages = &self.spec.register;
        let text_of = |v: &Val| match v {
            Val::Str(s) => Some(String::from_utf8_lossy(s).into_owned()),
            Val::Num(n) => Some(format_g(*n, 14)),
            _ => None,
        };
        let mut name = None;
        let mut description = None;
        let mut flags_value = Val::Nil;
        let callback = match values.as_slice() {
            [Val::Table(t)] => {
                let table = self.get_table(*t)?;
                let mut callback = None;
                let mut key = Val::Nil;
                let mut pairs = Vec::new();
                while pairs.len() <= 8 {
                    let Ok(Some((k, v))) = table.next(&key) else {
                        break;
                    };
                    key = k.clone();
                    pairs.push((k, v));
                }
                for (k, v) in pairs {
                    let Val::Str(k) = k else {
                        let m = messages.unknown_argument.clone();
                        return Err(self.register_error(&m));
                    };
                    match &*k {
                        b"function_name" => name = text_of(&v),
                        b"description" => description = text_of(&v),
                        b"callback" => callback = Some(v),
                        b"flags" => flags_value = v,
                        _ => {
                            let m = messages.unknown_argument.clone();
                            return Err(self.register_error(&m));
                        }
                    }
                }
                if name.is_none() {
                    let m = messages.no_name.clone();
                    return Err(self.register_error(&m));
                }
                match callback {
                    Some(f @ Val::Function(_)) => f,
                    _ => {
                        let m = messages.no_callback.clone();
                        return Err(self.register_error(&m));
                    }
                }
            }
            [_] => {
                let m = messages.single_not_table.clone();
                return Err(self.register_error(&m));
            }
            [n, f] => {
                name = text_of(n);
                if name.is_none() {
                    return Err(Fail::Unsupported);
                }
                if !matches!(f, Val::Function(_)) {
                    let m = messages.second_not_function.clone();
                    return Err(self.register_error(&m));
                }
                f.clone()
            }
            _ => {
                let m = messages.wrong_count.clone();
                return Err(self.register_error(&m));
            }
        };
        let name = name.ok_or(Fail::Unsupported)?;
        if name.is_empty() || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
            let m = messages.bad_name.clone();
            return Err(self.register_error(&m));
        }
        let mut flags = Vec::new();
        match flags_value {
            Val::Nil => {}
            Val::Table(t) => {
                let table = self.get_table(t)?;
                let mut items = Vec::new();
                for i in 1..=16u32 {
                    match table.get(&Val::Num(f64::from(i))) {
                        Val::Nil => break,
                        item => items.push(item),
                    }
                }
                for item in &items {
                    let flag = match item {
                        Val::Str(s) => String::from_utf8_lossy(s).into_owned(),
                        _ => return Err(Fail::Unsupported),
                    };
                    if !self.spec.flags.contains(&flag) {
                        let m = messages.unknown_flag.clone();
                        return Err(self.register_error(&m));
                    }
                    if !flags.contains(&flag) {
                        flags.push(flag);
                    }
                }
            }
            _ => {
                let m = messages.flags_not_table.clone();
                return Err(self.register_error(&m));
            }
        }
        // A name given twice and more functions than are kept are not answered.
        if self.registered.len() >= MAX_FUNCTIONS
            || self.registered.iter().any(|(r, _)| r.name == name)
        {
            return Err(Fail::Unsupported);
        }
        self.charge(name.len().saturating_add(128))?;
        self.registered.push((
            Registration {
                name,
                description,
                flags,
            },
            callback,
        ));
        Ok(())
    }
}

/// Functions one library registers.
const MAX_FUNCTIONS: usize = 32;

/// `REDIS_VERSION_NUM` of a version text.
fn version_number(version: &str) -> u32 {
    version.split('.').take(3).fold(0u32, |n, part| {
        (n << 8) | part.parse::<u32>().map_or(0, |p| p.min(255))
    })
}

fn library(it: &mut Interp<'_>, name: &str, fields: &[String]) -> Run<usize> {
    let mut t = Table::default();
    for field in fields {
        let value = match (name, field.as_str()) {
            ("math", "pi") => Val::Num(std::f64::consts::PI),
            ("math", "huge") => Val::Num(f64::INFINITY),
            ("redis", "LOG_DEBUG" | "REPL_NONE") => Val::Num(0.0),
            ("redis", "LOG_VERBOSE" | "REPL_AOF") => Val::Num(1.0),
            ("redis", "LOG_NOTICE" | "REPL_REPLICA" | "REPL_SLAVE") => Val::Num(2.0),
            ("redis", "LOG_WARNING" | "REPL_ALL") => Val::Num(3.0),
            ("redis", "REDIS_VERSION") => Val::str(&it.spec.version),
            ("redis", "REDIS_VERSION_NUM") => Val::Num(f64::from(version_number(&it.spec.version))),
            ("cjson", "null") => Val::Null,
            _ => {
                let at = format!("{name}.{field}");
                match it.spec.constants.get(&at) {
                    Some(text) => Val::str(text),
                    None => Val::Builtin(Rc::from(at)),
                }
            }
        };
        t.set(&Val::str(field), value);
    }
    t.readonly = true;
    ordered(it.spec, name, &mut t);
    it.table(t)
}

/// Gives a table of the sandbox the reference's order of its keys, when the persona has it.
fn ordered(spec: &LuaSpec, name: &str, t: &mut Table) {
    match spec.walk_order.get(name) {
        Some(order) => t.order = order.iter().map(|k| Rc::from(k.as_bytes())).collect(),
        None => t.unordered = true,
    }
}

/// The globals of a script (`arguments`: `KEYS` and `ARGV`), of a function, or of a library
/// that loads.
fn environment(it: &mut Interp<'_>, loading: bool, arguments: Option<[&[Bytes]; 2]>) -> Run<()> {
    let spec = it.spec;
    let mut globals = Table::default();
    (globals.readonly, globals.strict) = (true, true);
    if loading {
        globals.unordered = true;
        let id = library(it, "redis", &spec.load_redis)?;
        if let Some(t) = it.tables.get_mut(id) {
            t.strict = true;
        }
        globals.set(&Val::str("redis"), Val::Table(id));
    } else {
        for name in &spec.globals {
            let value = match name.as_str() {
                "KEYS" | "ARGV" => {
                    let Some([keys, argv]) = arguments else {
                        continue;
                    };
                    let from = if name == "KEYS" { keys } else { argv };
                    let mut items = Vec::with_capacity(from.len());
                    for a in from {
                        items.push(it.string(a)?);
                    }
                    it.list(items)?
                }
                "_G" => Val::Table(it.globals),
                "_VERSION" => Val::str("Lua 5.1"),
                other => match spec.libraries.get(other) {
                    Some(fields) => {
                        let id = library(it, other, fields)?;
                        if other == "string" {
                            it.string_lib = Some(id);
                        }
                        Val::Table(id)
                    }
                    None => Val::Builtin(Rc::from(other)),
                },
            };
            globals.set(&Val::str(name), value);
        }
        // A function's globals are not the script's: their order is not known.
        match arguments {
            Some(_) => ordered(spec, "_G", &mut globals),
            None => globals.unordered = true,
        }
    }
    let at = it.globals;
    if let Some(slot) = it.tables.get_mut(at) {
        *slot = globals;
    }
    Ok(())
}

/// 2⁶³: what a 64-bit integer holds is below it and at least its negation.
const TWO_63: f64 = 9_223_372_036_854_775_808.0;

/// What the server makes of the value a script returns.
fn reply(it: &mut Interp<'_>, v: &Val, depth: u32) -> Run<Value> {
    it.step(1)?;
    if depth > 32 {
        return Err(Fail::Unsupported);
    }
    Ok(match v {
        Val::Nil | Val::Function(_) | Val::Builtin(_) | Val::Null => Value::NullBulk,
        Val::Bool(true) => Value::Integer(1),
        Val::Bool(false) => Value::NullBulk,
        Val::Num(n) if (-TWO_63..TWO_63).contains(n) => Value::Integer(*n as i64),
        // What a larger number, an infinity or a NaN becomes depends on the processor.
        Val::Num(_) => Value::Integer(it.spec.out_of_range_integer.ok_or(Fail::Unsupported)?),
        Val::Str(s) => {
            it.charge(s.len())?;
            Value::Bulk(Bytes::copy_from_slice(s))
        }
        Val::Table(t) => {
            let table = it.get_table(*t)?;
            let text = |name: &str| match table.field(name) {
                Val::Str(s) => Some(Bytes::copy_from_slice(&s)),
                _ => None,
            };
            if let Some(e) = text("err") {
                return Ok(Value::Error(e));
            }
            if let Some(s) = text("ok") {
                return Ok(Value::Simple(s));
            }
            if let Val::Num(n) = table.field("double") {
                return Ok(Value::Double(format_g(n, 17)));
            }
            if !matches!(table.field("big_number"), Val::Nil)
                || !matches!(table.field("verbatim_string"), Val::Nil)
            {
                return Err(Fail::Unsupported);
            }
            for (kind, is_map) in [("map", true), ("set", false)] {
                let Val::Table(m) = table.field(kind) else {
                    continue;
                };
                let m = it.get_table(m)?;
                if m.unordered {
                    return Err(Fail::Unsupported);
                }
                let mut pairs = Vec::new();
                let mut key = Val::Nil;
                while let Ok(Some((k, v))) = m.next(&key) {
                    key = k.clone();
                    pairs.push((k, v));
                    if pairs.len() > 4096 {
                        return Err(Fail::Budget);
                    }
                }
                let mut entries = Vec::with_capacity(pairs.len());
                for (k, v) in pairs {
                    let k = reply(it, &k, depth + 1)?;
                    let v = if is_map {
                        reply(it, &v, depth + 1)?
                    } else {
                        Value::Null
                    };
                    entries.push((k, v));
                }
                return Ok(if is_map {
                    Value::Map(entries)
                } else {
                    Value::Set(entries.into_iter().map(|(k, _)| k).collect())
                });
            }
            let mut items = Vec::new();
            #[allow(clippy::cast_precision_loss)]
            for i in 1u32.. {
                let v = it.get_table(*t)?.get(&Val::Num(f64::from(i)));
                if matches!(v, Val::Nil) {
                    break;
                }
                it.charge(16)?;
                items.push(reply(it, &v, depth + 1)?);
            }
            Value::Array(items)
        }
    })
}

/// The reply of an error nothing caught.
fn raised(it: &Interp<'_>, value: &Val, line: u32, name: &str) -> Option<Vec<u8>> {
    let spec = it.spec;
    let text = match value {
        Val::Table(t) => match it.get_table(*t).ok()?.field("err") {
            Val::Str(s) => s.to_vec(),
            _ => spec.unknown_error.clone().into_bytes(),
        },
        other => {
            let message = match other {
                Val::Nil => b"nil".to_vec(),
                Val::Bool(b) => b.to_string().into_bytes(),
                Val::Num(n) if !n.is_nan() => format_g(*n, 14).into_bytes(),
                Val::Str(s) => s.to_vec(),
                _ => return None,
            };
            fill(&spec.prefixed, &[("message", &message)])
        }
    };
    Some(fill(
        &spec.raised,
        &[
            ("error", &text),
            ("name", name.as_bytes()),
            ("chunk", it.chunk.as_bytes()),
            ("line", line.to_string().as_bytes()),
        ],
    ))
}

fn finish(it: &mut Interp<'_>, result: Run<Vec<Val>>, name: &str) -> Outcome {
    let value = result.and_then(|v| {
        let first = v.into_iter().next().unwrap_or(Val::Nil);
        reply(it, &first, 0)
    });
    match value {
        Ok(v) => Outcome::Reply(v),
        Err(Fail::Raise { value, line }) => {
            raised(it, &value, line, name).map_or(Outcome::Unsupported, Outcome::Error)
        }
        Err(Fail::Unsupported) => Outcome::Unsupported,
        Err(Fail::Budget) => Outcome::Budget,
    }
}

/// Runs an `EVAL` script, named `sha` in its error texts.
pub(crate) fn run(
    spec: &LuaSpec,
    host: &mut (dyn Host + Send),
    limits: Limits<'_>,
    source: &[u8],
    arguments: [&[Bytes]; 2],
    sha: &str,
) -> Outcome {
    on_own_stack(move || {
        let Ok(chunk) = compile(source, 1) else {
            return Outcome::Unsupported;
        };
        if chunk.too_deep {
            return Outcome::Unsupported;
        }
        let mut it = Interp::new(spec, host, &spec.script_chunk, limits);
        let result =
            environment(&mut it, false, Some(arguments)).and_then(|()| it.run(&chunk.block));
        finish(&mut it, result, sha)
    })
    .unwrap_or(Outcome::Unsupported)
}

/// Why a library does not load.
pub(crate) enum LoadFailure {
    /// It does not compile.
    Compile(Fault),
    /// The error text of the reply.
    Error(Vec<u8>),
    Unsupported,
}

fn load_into(it: &mut Interp<'_>, chunk: &Chunk) -> Result<(), LoadFailure> {
    if chunk.too_deep {
        return Err(LoadFailure::Unsupported);
    }
    let result = environment(it, true, None).and_then(|()| it.run(&chunk.block));
    match result {
        Ok(_) => Ok(()),
        Err(Fail::Raise { value, .. }) => {
            let text = match &value {
                Val::Table(t) => match it.get_table(*t).map(|t| t.field("err")) {
                    Ok(Val::Str(s)) => Some(s.to_vec()),
                    _ => None,
                },
                Val::Str(s) => Some(fill(&it.spec.prefixed, &[("message", s)])),
                _ => None,
            };
            Err(text.map_or(LoadFailure::Unsupported, |t| {
                LoadFailure::Error(fill(&it.spec.load_error, &[("error", &t)]))
            }))
        }
        Err(Fail::Unsupported) => Err(LoadFailure::Unsupported),
        Err(Fail::Budget) => Err(LoadFailure::Error(
            it.spec.load_timeout.clone().into_bytes(),
        )),
    }
}

/// Runs the top of a library; the functions it registered.
pub(crate) fn load(
    spec: &LuaSpec,
    host: &mut (dyn Host + Send),
    limits: Limits<'_>,
    source: &[u8],
) -> Result<Vec<Registration>, LoadFailure> {
    on_own_stack(move || {
        let chunk = compile(source, 1).map_err(LoadFailure::Compile)?;
        let mut it = Interp::new(spec, host, &spec.function_chunk, limits);
        load_into(&mut it, &chunk)?;
        Ok(std::mem::take(&mut it.registered)
            .into_iter()
            .map(|(r, _)| r)
            .collect())
    })
    .unwrap_or(Err(LoadFailure::Unsupported))
}

/// Calls the function `name` of a library: it loads again, then runs.
pub(crate) fn call(
    spec: &LuaSpec,
    host: &mut (dyn Host + Send),
    limits: Limits<'_>,
    source: &[u8],
    name: &str,
    arguments: [&[Bytes]; 2],
) -> Outcome {
    on_own_stack(move || {
        let Ok(chunk) = compile(source, 1) else {
            return Outcome::Unsupported;
        };
        let mut it = Interp::new(spec, host, &spec.function_chunk, limits);
        if load_into(&mut it, &chunk).is_err() {
            return Outcome::Unsupported;
        }
        let Some(f) = it
            .registered
            .iter()
            .find(|(r, _)| r.name == name)
            .map(|(_, f)| f.clone())
        else {
            return Outcome::Unsupported;
        };
        let result = environment(&mut it, false, None).and_then(|()| {
            let mut args = Vec::with_capacity(2);
            for list in arguments {
                let mut items = Vec::with_capacity(list.len());
                for a in list {
                    items.push(it.string(a)?);
                }
                args.push(it.list(items)?);
            }
            it.call(&f, args, false)
        });
        finish(&mut it, result, name)
    })
    .unwrap_or(Outcome::Unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn spec() -> &'static LuaSpec {
        static SPEC: std::sync::OnceLock<LuaSpec> = std::sync::OnceLock::new();
        SPEC.get_or_init(load_spec)
    }

    fn load_spec() -> LuaSpec {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/captured-redis-8.12.2/persona.yaml"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let persona = crate::persona::RedisPersona::from_yaml(&text).unwrap();
        *persona.data_types.lua.unwrap()
    }

    /// A server that answers every command with its own name.
    struct Echo;

    impl Host for Echo {
        fn random_state(&mut self) -> Option<u64> {
            None
        }

        fn set_random_state(&mut self, _: u64) {}

        fn allowed(&mut self, args: &[Bytes]) -> Result<bool, Refusal> {
            Ok(!args.is_empty())
        }

        fn call(&mut self, args: Vec<Bytes>) -> Result<Value, Refusal> {
            match args.into_iter().next() {
                Some(name) => Ok(Value::Bulk(name)),
                None => Err(Refusal::Unsupported),
            }
        }
    }

    const LIMITS: Limits<'static> = Limits {
        steps: 200_000,
        memory: 1 << 20,
        clock: None,
    };

    fn eval(spec: &LuaSpec, source: &[u8]) -> Outcome {
        let keys = [Bytes::from_static(b"k")];
        let argv = [Bytes::from_static(b"1")];
        run(spec, &mut Echo, LIMITS, source, [&keys, &argv], "0")
    }

    /// The deepest scripts the parser takes, asked from a thread with little stack.
    #[test]
    fn deep_scripts_are_parsed_from_a_small_stack() {
        let sources = [
            format!("return {}1{}", "(".repeat(300), ")".repeat(300)),
            format!("return {}{}", "{".repeat(199), "}".repeat(199)),
            format!("{}{}", "if 1 then ".repeat(199), "end ".repeat(199)),
            format!("return {}1", "- ".repeat(300)),
            format!("return {}1", "1 .. ".repeat(198)),
            format!(
                "{}{}",
                "local function f() ".repeat(199),
                "end ".repeat(199)
            ),
            format!("return 1{}", " + 1".repeat(5000)),
            format!("return a{}", ".a".repeat(5000)),
            format!("x = {}1{}", "f(".repeat(198), ")".repeat(198)),
        ];
        std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || {
                for s in &sources {
                    let _ = check(s.as_bytes());
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// A clock that is at a fixed time.
    struct At(Duration);

    impl Env for At {
        fn now(&self) -> std::time::SystemTime {
            std::time::SystemTime::UNIX_EPOCH
        }
        fn monotonic(&self) -> Duration {
            self.0
        }
        fn fill_random(&self, buf: &mut [u8]) {
            buf.fill(0);
        }
    }

    /// Past the deadline a script ends, whatever it has left of its budget.
    #[test]
    fn the_clock_ends_a_run() {
        let spec = spec();
        let now = At(Duration::from_secs(2));
        let run_until = |until, source: &str| {
            let limits = Limits {
                steps: u64::MAX,
                memory: usize::MAX,
                clock: Some(Clock { env: &now, until }),
            };
            run(spec, &mut Echo, limits, source.as_bytes(), [&[], &[]], "0")
        };
        let past = Duration::from_secs(1);
        assert_eq!(run_until(past, "while true do end"), Outcome::Budget);
        assert_eq!(
            run_until(past, "return redis.call('ping')"),
            Outcome::Budget
        );
        assert_eq!(
            run_until(Duration::from_secs(3), "return 1"),
            Outcome::Reply(Value::Integer(1))
        );
    }

    /// Names are found whatever their length, and a variable read deep inside many is charged.
    #[test]
    fn names_are_compared_once_per_name() {
        let spec = spec();
        let long = "n".repeat(20_000);
        let source = format!("local {long} = 1 local function f() return {long} end return f()");
        assert_eq!(
            eval(spec, source.as_bytes()),
            Outcome::Reply(Value::Integer(1))
        );
    }

    /// Scripts written to use up time, memory or stack end without an answer or with an error.
    #[test]
    fn hostile_scripts_end() {
        let spec = spec();
        let scripts = [
            "while true do end",
            "local s = 'a' while true do s = s .. s end",
            "return string.rep('a', 1e9)",
            "return ('a'):rep(2^52)",
            "local t = {} for i = 1, 1e18 do t[i] = i end",
            "for i = 1, 1e300 do end",
            "local t = {} while true do t[#t+1] = {} end",
            "local t = {} for i = 1, 1e9 do t['k'..i] = string.rep('x', 100000) end",
            "local function f() return f() end return f()",
            "local function f(n) return f(n+1) + 1 end return f(1)",
            "return string.find(string.rep('a', 100000), 'a*a*a*a*a*b')",
            "return string.match(string.rep('a', 100000), '.-.-.-.-b$')",
            "return string.gsub(string.rep('a', 100000), '', string.rep('b', 100000))",
            "return string.gsub(string.rep('a', 100000), 'a', '%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0%0')",
            "return string.format('%099999999d', 1)",
            "return string.format(string.rep('%s', 100000), string.rep('a', 100000))",
            "local s = string.rep('a', 500000) local t = {} for i = 1, 1000 do t[i] = s end return table.concat(t)",
            "local s = string.rep('a', 500000) local t = {} for i = 1, 1000 do t[i] = s end return t",
            "local t = {} t[1] = t return t",
            "local t = {} t[1] = t t[2] = t return t",
            "local t = {} t[1] = t return cjson.encode(t)",
            "return cjson.decode(string.rep('[', 100000))",
            "return cjson.decode(string.rep('{\"a\":', 100000))",
            "local t = {} for i = 1, 100000 do t[i] = 'x' end return {unpack(t)}",
            "return {unpack({}, 1, 1e9)}",
            "local t = {} for i = 1, 100000 do t[i] = i % 7 end table.sort(t, function(a, b) return true end) return 1",
            "local t = {} while true do table.insert(t, 1, 0) end",
            "return select(1e9, 1)",
            "return string.byte(string.rep('a', 100000), 1, -1)",
            "return string.char(unpack({}, 1, 1e6))",
            "local x = 0 while true do x = redis.call('ping') end",
            "local a = {} for i = 1, 1e9 do a = {a} end",
            "local s = '' for i = 1, 1e9 do s = s .. 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' end",
            "local r = {} for w in string.gmatch(string.rep('a ', 100000), '%a*') do r[#r+1] = w end return #r",
            "return tostring(string.rep('a', 1000000) == string.rep('a', 1000000))",
            "while true do local s = string.upper(string.rep('a', 900000)) end",
            "while true do local x = #string.rep('a', 900000):lower() end",
            // Work whose size the script chooses, asked for by one step each time.
            "local p = '[' .. string.rep('a', 20000) .. ']' local s = string.rep('b', 90000) return string.find(s, p)",
            "local p = '[' .. string.rep('a', 20000) .. ']' local s = string.rep('b', 90000) for i = 1, 20 do string.find(s, p) end return 1",
            "local p = '[' .. string.rep('a', 20000) .. ']' local s = string.rep('b', 2000) for i = 1, 1e9 do string.match(s, p) end",
            "local p = '%f[' .. string.rep('a', 200000) .. ']' local s = string.rep('b', 2000) for i = 1, 1e9 do string.find(s, p) end",
            "local s = string.rep('a', 400000) local t = {} t[1] = 1 t.x = 1 while t[s] == nil do end",
            "local s = string.rep('a', 400000) local u = string.rep('a', 400000) while s == u do end",
            "local s = string.rep('a', 400000) local u = string.rep('a', 400000) while s <= u do end",
            "local s = string.rep('a', 400000) while true do local t = {[s] = 1} end",
            "local s = string.rep(' ', 500000) .. '1' while true do local x = s + 1 end",
            "local s = string.rep(' ', 500000) .. '1' while true do local x = tonumber(s) end",
            "local s = string.rep('a', 500000) while true do pcall(error, s) end",
            "local s = string.rep('a', 500000) while true do pcall(function() return _G[s] end) end",
            "local s = string.rep('a', 500000) while true do redis.call('exists', s) end",
            "local r = string.rep('%0', 200000) return string.gsub(string.rep('a', 100000), '()', r)",
            "local t = {} for i = 1, 5000 do t[i] = i end for i = 1, 5000 do t[i] = nil end while true do next(t) end",
            "local function f(...) while true do local a = ... end end f(unpack({}, 1, 7999))",
        ];
        // Functions inside functions, each with all the locals it can have: a global read in
        // the innermost one is looked for among all of them.
        let mut nested = String::new();
        for level in 0..14 {
            let names: Vec<String> = (0..190).map(|i| format!("v{level}_{i}")).collect();
            nested.push_str(&format!("local {} local function f() ", names.join(",")));
        }
        nested.push_str("while true do local x = redis end ");
        nested.push_str(&"end return f() ".repeat(14));
        for source in scripts.into_iter().chain([nested.as_str()]) {
            let started = std::time::Instant::now();
            let out = eval(spec, source.as_bytes());
            let took = started.elapsed();
            // Without a clock, so the budget alone ends each. A build without optimisation on
            // a loaded machine takes a tenth of this.
            assert!(
                took < std::time::Duration::from_secs(5),
                "{took:?} {source}"
            );
            eprintln!("{took:>12?} {source:.100}");
            if let Outcome::Reply(v) = &out {
                assert!(v.payload_len() <= 4 * LIMITS.memory, "{source}");
            }
        }
    }

    const WORDS: &[&str] = &[
        "local",
        "x",
        "y",
        "=",
        "1",
        "2",
        "'a'",
        "\"%d\"",
        "{",
        "}",
        "(",
        ")",
        "[",
        "]",
        ",",
        ";",
        ".",
        "..",
        "+",
        "-",
        "*",
        "/",
        "^",
        "%",
        "#",
        "==",
        "~=",
        "<",
        ">",
        "if",
        "then",
        "else",
        "end",
        "for",
        "in",
        "do",
        "while",
        "repeat",
        "until",
        "return",
        "break",
        "function",
        "nil",
        "true",
        "false",
        "and",
        "or",
        "not",
        "redis",
        "call",
        "pcall",
        "error",
        "string",
        "rep",
        "format",
        "gsub",
        "find",
        "table",
        "insert",
        "concat",
        "unpack",
        "pairs",
        "ipairs",
        "type",
        "tostring",
        "tonumber",
        "cjson",
        "decode",
        "encode",
        "KEYS",
        "ARGV",
        "math",
        "bit",
        "band",
        ":",
        "...",
        "[[",
        "]]",
        "--",
        "\n",
        "1e9",
        "0x10",
        "select",
        "sort",
        "next",
        "assert",
        "register_function",
        "error_reply",
        "status_reply",
        "sha1hex",
        "setresp",
        "log",
        "sub",
        "byte",
        "char",
        "gmatch",
        "match",
        "len",
        "upper",
    ];

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn arbitrary_bytes_compile_or_fault(source in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = check(&source);
        }

        #[test]
        fn token_soup_runs_or_is_refused(words in proptest::collection::vec(0..WORDS.len(), 0..60)) {
            let source: Vec<&str> = words.iter().filter_map(|&i| WORDS.get(i).copied()).collect();
            let _ = eval(spec(), source.join(" ").as_bytes());
        }

        #[test]
        fn calls_of_the_library_with_any_arguments(
            function in prop::sample::select(vec![
                "string.sub", "string.rep", "string.format", "string.find", "string.match",
                "string.gsub", "string.gmatch", "string.byte", "string.char", "table.concat",
                "table.insert", "table.remove", "table.sort", "unpack", "select", "tonumber",
                "tostring", "cjson.decode", "cjson.encode", "bit.tohex", "bit.lshift",
                "math.fmod", "math.max", "redis.call", "redis.error_reply", "redis.log", "error",
                "assert", "pcall", "next", "ipairs", "type", "redis.sha1hex", "redis.setresp",
                "xpcall", "cmsgpack.pack", "cmsgpack.unpack", "cmsgpack.unpack_one",
                "cmsgpack.unpack_limit", "struct.pack", "struct.unpack", "struct.size",
                "setmetatable", "getmetatable", "rawget", "rawset", "math.random",
                "math.randomseed", "math.modf", "table.maxn", "collectgarbage",
            ]),
            args in proptest::collection::vec(
                prop_oneof![
                    Just("nil".to_owned()),
                    Just("true".to_owned()),
                    Just("{}".to_owned()),
                    Just("{1,2,{'a'}}".to_owned()),
                    Just("string.len".to_owned()),
                    any::<i64>().prop_map(|n| n.to_string()),
                    Just("1/0".to_owned()),
                    Just("0/0".to_owned()),
                    "[%a-z0-9\\[\\]().*+?^$ -]{0,12}".prop_map(|s| format!("[==[{s}]==]")),
                    // Any bytes, as the payloads and formats of the parsing functions.
                    proptest::collection::vec(any::<u8>(), 0..24).prop_map(|bytes| {
                        let escaped: String =
                            bytes.iter().map(|b| format!("\\{b:03}")).collect();
                        format!("\"{escaped}\"")
                    }),
                ],
                0..5,
            ),
        ) {
            let source = format!("return {function}({})", args.join(","));
            let _ = eval(spec(), source.as_bytes());
        }
    }
}
