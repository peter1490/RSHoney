//! The functions of the sandbox that are run. One the sandbox has and this module does not
//! makes the script a miss.

use std::rc::Rc;

use bytes::Bytes;

use super::interp::{Fail, Interp, Run, STEP_ENTRIES, Site};
use super::json;
use super::pack::{self, texts};
use super::pattern::{Fault, Matcher, Piece, Refused};
use super::value::{Table, Val, format_g, format_shortest};
use super::{Refusal, fill};
use crate::resp::Value;

/// `LUAI_MAXCSTACK`: the most values `unpack` gives.
const MAX_UNPACK: i64 = 7999;
/// Steps a pattern may take in one call.
const PATTERN_STEPS: u64 = 100_000;

/// The arguments of one call.
pub(super) struct Args<'a> {
    /// The name the function is known by.
    name: &'a str,
    values: Vec<Val>,
    /// Not called by a line of the script, so the reference does not know the name.
    anonymous: bool,
    /// How the line that calls names the function.
    site: Option<Site>,
}

impl Args<'_> {
    pub(super) fn count(&self) -> usize {
        self.values.len()
    }

    pub(super) fn get(&self, i: usize) -> Val {
        self.values.get(i).cloned().unwrap_or(Val::Nil)
    }

    fn given(&self, i: usize) -> bool {
        !matches!(self.values.get(i), None | Some(Val::Nil))
    }

    pub(super) fn bad(&self, it: &Interp<'_>, i: usize, detail: &[u8]) -> Fail {
        self.bad_at(it, i.saturating_add(1), detail)
    }

    /// A refusal of the argument the reference numbers `index`.
    pub(super) fn bad_at(&self, it: &Interp<'_>, index: usize, detail: &[u8]) -> Fail {
        let function: &[u8] = match &self.site {
            _ if self.anonymous => b"?",
            Some(Site { name: Some(n), .. }) => n,
            Some(_) => b"?",
            None => self.name.as_bytes(),
        };
        // A method's receiver is not counted.
        let method = self.site.as_ref().is_some_and(|s| s.method);
        let index = if method {
            index.saturating_sub(1)
        } else {
            index
        };
        let own = it
            .spec
            .runtime
            .bad_self
            .as_ref()
            .filter(|_| method && index == 0);
        let m = fill(
            own.unwrap_or(&it.spec.runtime.bad_argument),
            &[
                ("index", index.to_string().as_bytes()),
                ("function", function),
                ("detail", detail),
            ],
        );
        it.raise(&m)
    }

    fn expected(&self, it: &Interp<'_>, i: usize, what: &str) -> Fail {
        let got = self
            .values
            .get(i)
            .map_or(it.spec.runtime.no_value.as_str(), |v| v.type_name());
        let detail = fill(
            &it.spec.runtime.expected_got,
            &[("expected", what.as_bytes()), ("got", got.as_bytes())],
        );
        self.bad(it, i, &detail)
    }

    pub(super) fn string(&self, it: &Interp<'_>, i: usize) -> Run<Rc<[u8]>> {
        match self.values.get(i) {
            Some(Val::Str(s)) => Ok(Rc::clone(s)),
            Some(Val::Num(n)) if !n.is_nan() => Ok(Rc::from(format_g(*n, 14).as_bytes())),
            _ => Err(self.expected(it, i, "string")),
        }
    }

    pub(super) fn number(&self, it: &Interp<'_>, i: usize) -> Run<f64> {
        let number = match self.values.get(i) {
            Some(v) => it.number_of(v)?,
            None => None,
        };
        number.ok_or_else(|| self.expected(it, i, "number"))
    }

    /// An integer argument, truncated as C converts it; `default` when absent.
    pub(super) fn integer(&self, it: &Interp<'_>, i: usize, default: Option<i64>) -> Run<i64> {
        if let (false, Some(d)) = (self.given(i), default) {
            return Ok(d);
        }
        let n = self.number(it, i)?;
        if n.is_finite() && n.abs() < 9.0e18 {
            Ok(n as i64)
        } else {
            Err(Fail::Unsupported)
        }
    }

    fn table(&self, it: &Interp<'_>, i: usize) -> Run<usize> {
        match self.values.get(i) {
            Some(Val::Table(t)) => Ok(*t),
            _ => Err(self.expected(it, i, "table")),
        }
    }
}

#[allow(clippy::cast_precision_loss)]
fn num(n: usize) -> Val {
    Val::Num(n as f64)
}

/// A position of `string.sub` and its kin: negative from the end.
fn position(p: i64, len: usize) -> i64 {
    if p >= 0 {
        p
    } else {
        let len = i64::try_from(len).unwrap_or(i64::MAX);
        len.saturating_add(p).saturating_add(1).max(0)
    }
}

/// `s[from..=to]`, positions counted from 1, clamped.
fn slice(len: usize, from: i64, to: i64) -> (usize, usize) {
    let from = usize::try_from(from.max(1) - 1).unwrap_or(usize::MAX);
    let to = usize::try_from(to.max(0)).unwrap_or(usize::MAX).min(len);
    (from.min(to), to)
}

/// Refuses a library function that writes to a table of the sandbox.
fn writable(it: &mut Interp<'_>, t: usize) -> Run<()> {
    if it.get_table(t)?.readonly {
        let m = it.spec.runtime.readonly.clone();
        return Err(it.raise_bare(m.as_bytes()));
    }
    Ok(())
}

/// The array `1..=#t`.
fn sequence(it: &mut Interp<'_>, t: usize) -> Run<Vec<Val>> {
    let table = it.get_table(t)?;
    let n = table.len();
    it.step(n)?;
    it.charge(n.saturating_mul(16))?;
    let table = it.get_table(t)?;
    Ok((1..=n).map(|i| table.get(&num(i))).collect())
}

pub(super) fn call(
    it: &mut Interp<'_>,
    full: &str,
    values: Vec<Val>,
    from_lua: bool,
) -> Run<Vec<Val>> {
    it.step(1)?;
    let outer = std::mem::replace(&mut it.from_c, !from_lua);
    let result = dispatch(it, full, values, from_lua);
    it.from_c = outer;
    result
}

fn dispatch(it: &mut Interp<'_>, full: &str, values: Vec<Val>, from_lua: bool) -> Run<Vec<Val>> {
    let (lib, name) = full.split_once('.').unwrap_or(("", full));
    let site = it.site.take();
    let args = Args {
        name,
        values,
        anonymous: !from_lua,
        site: site.filter(|_| from_lua),
    };
    match lib {
        "" => base(it, args, from_lua),
        "string" => string(it, args),
        "table" => table(it, args),
        "math" => math(it, args),
        "redis" => redis(it, args),
        "bit" => bit(it, args),
        "cjson" => cjson(it, args),
        "cmsgpack" => pack::cmsgpack(it, name, &args),
        "struct" => pack::structure(it, name, &args),
        "os" if name == "clock" => Ok(vec![Val::Num(0.0)]),
        "gmatch" => {
            // The iterator `string.gmatch` returned: its matches are in a table.
            let id: usize = name.parse().map_err(|_| Fail::Unsupported)?;
            let at = match it.get_table(id)?.field("at") {
                Val::Num(n) => n,
                _ => return Err(Fail::Unsupported),
            };
            let found = it.get_table(id)?.get(&Val::Num(at));
            it.set_raw(id, &Val::str("at"), Val::Num(at + 1.0))?;
            match found {
                Val::Table(m) => sequence(it, m),
                _ => Ok(vec![Val::Nil]),
            }
        }
        _ => Err(Fail::Unsupported),
    }
}

/// What `tostring` makes of a value.
fn tostring(it: &mut Interp<'_>, v: Val) -> Run<Val> {
    if let Val::Table(t) = v {
        let method = it.metamethod(t, "__tostring")?;
        if !matches!(method, Val::Nil) {
            let out = it.call(&method, vec![v], false)?;
            return Ok(out.into_iter().next().unwrap_or(Val::Nil));
        }
    }
    Ok(match v {
        Val::Nil => Val::str("nil"),
        Val::Bool(b) => Val::str(if b { "true" } else { "false" }),
        Val::Num(n) if !n.is_nan() => Val::str(format_g(n, 14)),
        // How the C library prints a NaN depends on the machine.
        Val::Num(_) => return Err(Fail::Unsupported),
        v @ Val::Str(_) => v,
        other => {
            // The reference hides the address.
            let spec = texts(it)?;
            let shown = fill(&spec.opaque, &[("type", other.type_name().as_bytes())]);
            it.string(&shown)?
        }
    })
}

/// The one metatable of every string.
fn string_meta(it: &mut Interp<'_>) -> Run<usize> {
    if let Some(t) = it.string_meta {
        return Ok(t);
    }
    let lib = it.string_lib.ok_or(Fail::Unsupported)?;
    let mut meta = Table::default();
    meta.set(&Val::str("__index"), Val::Table(lib));
    meta.readonly = true;
    let t = it.table(meta)?;
    it.string_meta = Some(t);
    Ok(t)
}

fn base(it: &mut Interp<'_>, args: Args<'_>, from_lua: bool) -> Run<Vec<Val>> {
    Ok(match args.name {
        "tostring" | "tonumber" | "type" | "assert" | "getmetatable" if args.values.is_empty() => {
            let spec = texts(it)?;
            return Err(args.bad(it, 0, spec.value_expected.as_bytes()));
        }
        "tostring" => vec![tostring(it, args.get(0))?],
        "setmetatable" => {
            let t = args.table(it, 0)?;
            let meta = match args.values.get(1) {
                Some(Val::Nil) => None,
                Some(Val::Table(m)) => Some(*m),
                _ => {
                    let spec = texts(it)?;
                    return Err(args.bad(it, 1, spec.metatable_type.as_bytes()));
                }
            };
            if !matches!(it.metamethod(t, "__metatable")?, Val::Nil) {
                let spec = texts(it)?;
                return Err(it.raise(spec.protected_metatable.as_bytes()));
            }
            writable(it, t)?;
            if let Some(table) = it.tables.get_mut(t) {
                table.meta = meta;
            }
            vec![Val::Table(t)]
        }
        "getmetatable" => vec![match args.get(0) {
            Val::Table(t) => {
                let table = it.get_table(t)?;
                // What protects the globals is not reproduced.
                if table.strict {
                    return Err(Fail::Unsupported);
                }
                match table.meta {
                    Some(m) => match it.get_table(m)?.field("__metatable") {
                        Val::Nil => Val::Table(m),
                        shown => shown,
                    },
                    None => Val::Nil,
                }
            }
            Val::Str(_) => Val::Table(string_meta(it)?),
            _ => Val::Nil,
        }],
        "rawget" => {
            let t = args.table(it, 0)?;
            if args.values.len() < 2 {
                let spec = texts(it)?;
                return Err(args.bad(it, 1, spec.value_expected.as_bytes()));
            }
            let key = args.get(1);
            it.scan_key(&key)?;
            vec![it.get_table(t)?.get(&key)]
        }
        "rawset" => {
            let t = args.table(it, 0)?;
            if args.values.len() < 3 {
                let spec = texts(it)?;
                let missing = args.values.len();
                return Err(args.bad(it, missing, spec.value_expected.as_bytes()));
            }
            writable(it, t)?;
            let key = args.get(1);
            // The library says this without a position.
            let refused = match &key {
                Val::Nil => Some(&it.spec.runtime.nil_index),
                Val::Num(n) if n.is_nan() => Some(&it.spec.runtime.nan_index),
                _ => None,
            };
            if let Some(m) = refused {
                return Err(it.raise_bare(m.as_bytes()));
            }
            it.set_raw(t, &key, args.get(2))?;
            vec![Val::Table(t)]
        }
        "rawequal" => {
            if args.values.len() < 2 {
                let spec = texts(it)?;
                let missing = args.values.len();
                return Err(args.bad(it, missing, spec.value_expected.as_bytes()));
            }
            vec![Val::Bool(args.get(0).same(&args.get(1)))]
        }
        "collectgarbage" => {
            let option: Rc<[u8]> = if args.given(0) {
                args.string(it, 0)?
            } else {
                Rc::from(&b"collect"[..])
            };
            match &option[..] {
                b"stop" | b"restart" | b"collect" => vec![Val::Num(0.0)],
                b"step" => vec![Val::Bool(false)],
                // What the collector holds and how it is tuned are not modelled.
                b"count" | b"setpause" | b"setstepmul" => return Err(Fail::Unsupported),
                other => {
                    let spec = texts(it)?;
                    let message = fill(&spec.invalid_option, &[("option", other)]);
                    return Err(args.bad(it, 0, &message));
                }
            }
        }
        "tonumber" => {
            let base = args.integer(it, 1, Some(10))?;
            if base == 10 {
                vec![it.number_of(&args.get(0))?.map_or(Val::Nil, Val::Num)]
            } else {
                let base = u32::try_from(base)
                    .ok()
                    .filter(|b| (2..=36).contains(b))
                    .ok_or(Fail::Unsupported)?;
                let s = args.string(it, 0)?;
                it.scan(s.len())?;
                let t = std::str::from_utf8(&s).unwrap_or("").trim();
                let t = if base == 16 {
                    t.strip_prefix("0x")
                        .or_else(|| t.strip_prefix("0X"))
                        .unwrap_or(t)
                } else {
                    t
                };
                #[allow(clippy::cast_precision_loss)]
                let v = u64::from_str_radix(t, base)
                    .ok()
                    .filter(|_| !t.starts_with('+'))
                    .map_or(Val::Nil, |n| Val::Num(n as f64));
                vec![v]
            }
        }
        "type" => vec![Val::str(args.get(0).type_name())],
        "error" => {
            let level = args.integer(it, 1, Some(1))?;
            let v = args.get(0);
            let text = match &v {
                Val::Str(s) => Some(s.to_vec()),
                Val::Num(n) if !n.is_nan() => Some(format_g(*n, 14).into_bytes()),
                // How the C library prints a NaN depends on the machine.
                Val::Num(_) => return Err(Fail::Unsupported),
                _ => None,
            };
            let line = it.line;
            // The position of the function at `level`, when it is in the script; level 1 is
            // whoever called `error`, which `pcall` does itself.
            let at = match (level, from_lua) {
                (1, true) | (2, false) => Some(line),
                (2, true) => Some(it.frame.call_line).filter(|&l| l > 0),
                _ => None,
            };
            let value = match text {
                Some(m) if level > 0 => match at {
                    Some(at) => {
                        it.charge(m.len())?;
                        it.positioned(at, &m)
                    }
                    None => it.string(&m)?,
                },
                _ => v,
            };
            return Err(Fail::Raise { value, line });
        }
        "assert" => {
            if !args.get(0).truthy() {
                let m = if args.given(1) {
                    args.string(it, 1)?.to_vec()
                } else {
                    it.spec.runtime.assertion.clone().into_bytes()
                };
                return Err(it.raise(&m));
            }
            args.values
        }
        "pcall" if !args.values.is_empty() => {
            let mut rest = args.values;
            let f = rest.remove(0);
            match protected(it, &f, rest)? {
                Ok(mut v) => {
                    v.insert(0, Val::Bool(true));
                    v
                }
                Err(value) => {
                    // An error table is given to the script as its text.
                    let value = match &value {
                        Val::Table(t) => match it.get_table(*t)?.field("err") {
                            e @ Val::Str(_) => e,
                            _ => value,
                        },
                        _ => value,
                    };
                    vec![Val::Bool(false), value]
                }
            }
        }
        // The handler is given the error as it was raised.
        "xpcall" => {
            let Some(handler) = args.values.get(1).cloned() else {
                let Some(functions) = it.spec.functions.as_ref() else {
                    return Err(Fail::Unsupported);
                };
                let text = functions.value_expected.clone();
                return Err(args.bad(it, 1, text.as_bytes()));
            };
            let f = args.values.first().cloned().unwrap_or(Val::Nil);
            match protected(it, &f, Vec::new())? {
                Ok(mut v) => {
                    v.insert(0, Val::Bool(true));
                    v
                }
                Err(value) => {
                    let handled = match it.callable(&handler) {
                        true => protected(it, &handler, vec![value])?.ok(),
                        false => None,
                    };
                    let result = match handled {
                        Some(v) => v.into_iter().next().unwrap_or(Val::Nil),
                        None => match &it.spec.runtime.error_in_handling {
                            Some(text) => Val::str(text),
                            None => return Err(Fail::Unsupported),
                        },
                    };
                    vec![Val::Bool(false), result]
                }
            }
        }
        "unpack" => {
            let t = args.table(it, 0)?;
            let from = args.integer(it, 1, Some(1))?;
            let len = i64::try_from(it.get_table(t)?.len()).unwrap_or(i64::MAX);
            let to = args.integer(it, 2, Some(len))?;
            if from > to {
                return Ok(Vec::new());
            }
            let count = to.saturating_sub(from).saturating_add(1);
            if count > MAX_UNPACK {
                let m = it.spec.runtime.unpack_overflow.clone();
                return Err(it.raise(m.as_bytes()));
            }
            it.step(usize::try_from(count).unwrap_or(usize::MAX))?;
            let table = it.get_table(t)?;
            #[allow(clippy::cast_precision_loss)]
            (0..count)
                .map(|i| table.get(&Val::Num(from.saturating_add(i) as f64)))
                .collect()
        }
        "ipairs" => {
            let t = args.table(it, 0)?;
            vec![
                Val::Builtin(Rc::from("ipairs_next")),
                Val::Table(t),
                Val::Num(0.0),
            ]
        }
        "ipairs_next" => {
            let t = args.table(it, 0)?;
            let i = args.number(it, 1)? + 1.0;
            match it.get_table(t)?.get(&Val::Num(i)) {
                Val::Nil => vec![Val::Nil],
                v => vec![Val::Num(i), v],
            }
        }
        "pairs" => {
            let t = args.table(it, 0)?;
            vec![Val::Builtin(Rc::from("next")), Val::Table(t), Val::Nil]
        }
        "next" => {
            let t = args.table(it, 0)?;
            it.scan_key(&args.get(1))?;
            let table = it.get_table(t)?;
            if table.unordered {
                return Err(Fail::Unsupported);
            }
            let Ok((pair, walked)) = table.next_counted(&args.get(1)) else {
                return Err(Fail::Unsupported);
            };
            it.step(walked / STEP_ENTRIES)?;
            match pair {
                Some((k, v)) => vec![k, v],
                None => vec![Val::Nil],
            }
        }
        "select" => {
            let rest = args.values.len().saturating_sub(1);
            if matches!(args.get(0), Val::Str(s) if s.first() == Some(&b'#')) {
                vec![num(rest)]
            } else {
                let n = args.integer(it, 0, None)?;
                let rest_len = i64::try_from(rest).unwrap_or(i64::MAX);
                let from = if n < 0 {
                    rest_len.saturating_add(n)
                } else {
                    n.saturating_sub(1)
                };
                if n == 0 || from < 0 {
                    return Err(match &it.spec.runtime.select_range {
                        Some(text) => args.bad(it, 0, text.as_bytes()),
                        None => Fail::Unsupported,
                    });
                }
                let from = usize::try_from(from).unwrap_or(usize::MAX);
                args.values
                    .into_iter()
                    .skip(from.saturating_add(1))
                    .collect()
            }
        }
        _ => return Err(Fail::Unsupported),
    })
}

/// `%q`.
fn quote(s: &[u8], out: &mut Vec<u8>) {
    out.push(b'"');
    for &c in s {
        match c {
            b'"' | b'\\' | b'\n' => out.extend_from_slice(&[b'\\', c]),
            b'\r' => out.extend_from_slice(b"\\r"),
            0 => out.extend_from_slice(b"\\000"),
            c => out.push(c),
        }
    }
    out.push(b'"');
}

/// `%e` of C with `precision` digits after the point.
fn exponent(v: f64, precision: usize) -> String {
    let s = format!("{v:.precision$e}");
    match s.split_once('e') {
        Some((m, e)) => {
            let e: i32 = e.parse().unwrap_or(0);
            let sign = if e < 0 { '-' } else { '+' };
            format!("{m}e{sign}{:02}", e.unsigned_abs())
        }
        None => s,
    }
}

fn format(it: &mut Interp<'_>, args: &Args<'_>) -> Run<Vec<u8>> {
    let f = args.string(it, 0)?;
    it.scan(f.len())?;
    let mut out = Vec::new();
    let mut i = 0;
    let mut used = 0usize;
    while let Some(&c) = f.get(i) {
        i += 1;
        if c != b'%' {
            out.push(c);
            continue;
        }
        if f.get(i) == Some(&b'%') {
            out.push(b'%');
            i += 1;
            continue;
        }
        let (mut left, mut zero) = (false, false);
        let (mut plus, mut space, mut alternate) = (false, false, false);
        let mut flags = 0;
        while let Some(&flag) = f.get(i) {
            match flag {
                b'-' => left = true,
                b'0' => zero = true,
                b'+' => plus = true,
                b' ' => space = true,
                b'#' => alternate = true,
                _ => break,
            }
            i += 1;
            // More flags than there are kinds is refused.
            flags += 1;
            if flags > 5 {
                return Err(match &it.spec.runtime.format_flags {
                    Some(text) => it.raise(text.as_bytes()),
                    None => Fail::Unsupported,
                });
            }
        }
        let number = |i: &mut usize| {
            let mut n = 0usize;
            let mut digits = 0;
            while let Some(d) = f.get(*i).filter(|d| d.is_ascii_digit()) {
                n = n * 10 + usize::from(d - b'0');
                *i += 1;
                digits += 1;
                if digits > 2 {
                    return None;
                }
            }
            Some(n)
        };
        let width = number(&mut i).ok_or(Fail::Unsupported)?;
        let precision = if f.get(i) == Some(&b'.') {
            i += 1;
            Some(number(&mut i).ok_or(Fail::Unsupported)?)
        } else {
            None
        };
        let conversion = f.get(i).copied().ok_or(Fail::Unsupported)?;
        i += 1;
        used += 1;
        if used >= args.values.len() {
            // The argument is missing.
            return Err(args.expected(
                it,
                used,
                if conversion == b's' || conversion == b'q' {
                    "string"
                } else {
                    "number"
                },
            ));
        }
        let numeric = !matches!(conversion, b's' | b'c');
        // `#` with `g` keeps the trailing zeros, which is not done here.
        if alternate && conversion == b'g' {
            return Err(Fail::Unsupported);
        }
        let body: Vec<u8> = match conversion {
            b'd' | b'i' => {
                if precision.is_some() {
                    return Err(Fail::Unsupported);
                }
                args.integer(it, used, None)?.to_string().into_bytes()
            }
            b'u' | b'x' | b'X' | b'o' => {
                if precision.is_some() {
                    return Err(Fail::Unsupported);
                }
                let n = args.integer(it, used, None)? as u64;
                match conversion {
                    b'x' => format!("{n:x}"),
                    b'X' => format!("{n:X}"),
                    b'o' => format!("{n:o}"),
                    _ => n.to_string(),
                }
                .into_bytes()
            }
            b'f' | b'e' | b'g' => {
                let n = args.number(it, used)?;
                if !n.is_finite() || n.abs() > 1e100 {
                    return Err(Fail::Unsupported);
                }
                let p = precision.unwrap_or(6);
                match conversion {
                    b'f' => format!("{n:.p$}"),
                    b'e' => exponent(n, p),
                    _ => format_g(n, p.max(1)),
                }
                .into_bytes()
            }
            b'c' => vec![args.integer(it, used, None)? as u8],
            b's' => {
                let s = args.string(it, used)?;
                let n = precision.map_or(s.len(), |p| p.min(s.len()));
                s.get(..n).unwrap_or(&[]).to_vec()
            }
            b'q' => {
                let s = args.string(it, used)?;
                if s.len() > it.room() / 2 {
                    return Err(Fail::Budget);
                }
                let mut q = Vec::new();
                quote(&s, &mut q);
                out.extend_from_slice(&q);
                continue;
            }
            _ => return Err(Fail::Unsupported),
        };
        let mut body = body;
        match conversion {
            b'd' | b'i' | b'f' | b'e' | b'g' if !body.starts_with(b"-") => {
                if plus {
                    body.insert(0, b'+');
                } else if space {
                    body.insert(0, b' ');
                }
            }
            _ => {}
        }
        // The marks of the alternate form; none before a zero.
        if alternate && body.iter().any(|&c| c != b'0') {
            match conversion {
                b'x' => body.splice(0..0, *b"0x").for_each(drop),
                b'X' => body.splice(0..0, *b"0X").for_each(drop),
                b'o' => body.insert(0, b'0'),
                _ => {}
            }
        }
        // A point even without digits behind it.
        if alternate && precision == Some(0) {
            match conversion {
                b'f' => body.push(b'.'),
                b'e' => {
                    if let Some(e) = body.iter().position(|&c| c == b'e') {
                        body.insert(e, b'.');
                    }
                }
                _ => {}
            }
        }
        let pad = width.saturating_sub(body.len());
        if left {
            out.extend_from_slice(&body);
            out.extend(std::iter::repeat_n(b' ', pad));
        } else if zero && numeric {
            // Zeros go between the sign or the prefix and the digits.
            let sign = match body.as_slice() {
                [b'-' | b'+' | b' ', ..] => 1,
                [b'0', b'x' | b'X', ..] => 2,
                _ => 0,
            };
            out.extend_from_slice(body.get(..sign).unwrap_or(&[]));
            out.extend(std::iter::repeat_n(b'0', pad));
            out.extend_from_slice(body.get(sign..).unwrap_or(&[]));
        } else {
            out.extend(std::iter::repeat_n(b' ', pad));
            out.extend_from_slice(&body);
        }
        if out.len() > it.room() {
            return Err(Fail::Budget);
        }
    }
    Ok(out)
}

fn refused(it: &Interp<'_>, r: Refused) -> Fail {
    let fault = match r {
        Refused::Malformed(fault) => fault,
        Refused::Budget => return Fail::Budget,
    };
    let Some(texts) = it.spec.runtime.patterns.as_deref() else {
        return Fail::Unsupported;
    };
    let text = match fault {
        Fault::EndsWithEscape => &texts.ends_with_escape,
        Fault::MissingBracket => &texts.missing_bracket,
        Fault::TooManyCaptures => &texts.too_many_captures,
        Fault::InvalidCapture => &texts.invalid_capture,
        Fault::Unbalanced => &texts.unbalanced,
        Fault::Frontier => &texts.frontier,
        Fault::CaptureIndex => &texts.capture_index,
        Fault::Unfinished => &texts.unfinished,
    };
    it.raise(text.as_bytes())
}

fn piece(it: &mut Interp<'_>, p: &Piece<'_>) -> Run<Val> {
    match p {
        Piece::Text(t) => it.string(t),
        Piece::Position(n) => Ok(num(*n)),
    }
}

/// Every match of `pat` in `s`: `(start, end, captures)`.
type Found = Vec<(usize, usize, Vec<Val>)>;

/// `lazy`: a capture that is not closed only matters when it is asked for; such a match has
/// no captures.
fn matches(it: &mut Interp<'_>, s: &[u8], pat: &[u8], most: usize, lazy: bool) -> Run<Found> {
    let anchored = pat.first() == Some(&b'^');
    let from = usize::from(anchored);
    let mut m = Matcher::new(s, pat, PATTERN_STEPS);
    let mut found = Vec::new();
    let mut at = 0usize;
    while found.len() < most {
        let end = m.at(at, from).map_err(|r| refused(it, r))?;
        if let Some(end) = end {
            let pieces = match m.pieces(Some((at, end))) {
                Err(Refused::Malformed(Fault::Unfinished)) if lazy => Vec::new(),
                other => other.map_err(|r| refused(it, r))?,
            };
            let mut values = Vec::with_capacity(pieces.len());
            for p in &pieces {
                values.push(piece(it, p)?);
            }
            found.push((at, end, values));
        }
        match end {
            Some(end) if end > at => at = end,
            _ => at += 1,
        }
        if anchored || at > s.len() {
            break;
        }
    }
    matched(it, &m)?;
    Ok(found)
}

/// Charges the steps a matcher took to the script.
fn matched(it: &Interp<'_>, m: &Matcher<'_>) -> Run<()> {
    let used = PATTERN_STEPS.saturating_sub(m.steps);
    it.step(usize::try_from(used / 16).unwrap_or(usize::MAX))
}

/// `find` and `match` of a pattern: the first match at or after `init` of `s`.
fn first_match(
    it: &mut Interp<'_>,
    s: &[u8],
    pat: &[u8],
    init: usize,
    find: bool,
) -> Run<Vec<Val>> {
    let rest = s.get(init..).unwrap_or(&[]);
    let anchored = pat.first() == Some(&b'^');
    let mut m = Matcher::new(rest, pat, PATTERN_STEPS);
    let mut at = 0;
    let found = loop {
        match m.at(at, usize::from(anchored)) {
            Ok(Some(end)) => break Some(end),
            Ok(None) => {}
            Err(r) => return Err(refused(it, r)),
        }
        at += 1;
        if anchored || at > rest.len() {
            break None;
        }
    };
    matched(it, &m)?;
    let Some(end) = found else {
        return Ok(vec![Val::Nil]);
    };
    let whole = (!find).then_some((at, end));
    let pieces = m.pieces(whole).map_err(|r| refused(it, r))?;
    let mut out = Vec::new();
    if find {
        out.push(num(init + at + 1));
        out.push(num(init + end));
    }
    for p in &pieces {
        let v = match p {
            Piece::Position(n) => num(init + n),
            other => piece(it, other)?,
        };
        out.push(v);
    }
    Ok(out)
}

fn string(it: &mut Interp<'_>, args: Args<'_>) -> Run<Vec<Val>> {
    Ok(match args.name {
        "len" => vec![num(args.string(it, 0)?.len())],
        "upper" | "lower" => {
            let mut s = args.string(it, 0)?.to_vec();
            if args.name == "upper" {
                s.make_ascii_uppercase();
            } else {
                s.make_ascii_lowercase();
            }
            vec![it.string(&s)?]
        }
        "reverse" => {
            let mut s = args.string(it, 0)?.to_vec();
            s.reverse();
            vec![it.string(&s)?]
        }
        "sub" => {
            let s = args.string(it, 0)?;
            let from = position(args.integer(it, 1, None)?, s.len());
            let to = position(args.integer(it, 2, Some(-1))?, s.len());
            let (a, b) = slice(s.len(), from, to);
            vec![it.string(s.get(a..b).unwrap_or(&[]))?]
        }
        "rep" => {
            let s = args.string(it, 0)?;
            let n = usize::try_from(args.integer(it, 1, None)?.max(0)).unwrap_or(usize::MAX);
            let len = s.len().checked_mul(n).ok_or(Fail::Budget)?;
            if len > it.room() {
                return Err(Fail::Budget);
            }
            let out = if s.is_empty() {
                Vec::new()
            } else {
                s.repeat(n)
            };
            vec![it.string(&out)?]
        }
        "byte" => {
            let s = args.string(it, 0)?;
            let from = position(args.integer(it, 1, Some(1))?, s.len());
            let to = position(args.integer(it, 2, Some(from))?, s.len());
            let (a, b) = slice(s.len(), from, to);
            if b.saturating_sub(a) > usize::try_from(MAX_UNPACK).unwrap_or(0) {
                return Err(Fail::Unsupported);
            }
            it.step(b.saturating_sub(a))?;
            s.get(a..b)
                .unwrap_or(&[])
                .iter()
                .map(|&c| Val::Num(f64::from(c)))
                .collect()
        }
        "char" => {
            let mut out = Vec::with_capacity(args.values.len().min(64));
            for i in 0..args.values.len() {
                let n = args.integer(it, i, None)?;
                let Ok(c) = u8::try_from(n) else {
                    let m = it.spec.runtime.invalid_value.clone();
                    return Err(args.bad(it, i, m.as_bytes()));
                };
                out.push(c);
            }
            vec![it.string(&out)?]
        }
        "format" => {
            let out = format(it, &args)?;
            vec![it.string(&out)?]
        }
        "find" | "match" => {
            let s = args.string(it, 0)?;
            let pat = args.string(it, 1)?;
            let init = position(args.integer(it, 2, Some(1))?, s.len()).max(1) - 1;
            let init = usize::try_from(init).unwrap_or(usize::MAX).min(s.len());
            let find = args.name == "find";
            it.scan(pat.len())?;
            let special = pat.iter().any(|c| b"^$*+?.([%-".contains(c));
            if find && (args.get(3).truthy() || !special) {
                let hit = if pat.is_empty() {
                    Some(0)
                } else {
                    it.scan(s.len().saturating_mul(pat.len()))?;
                    s.get(init..)
                        .unwrap_or(&[])
                        .windows(pat.len())
                        .position(|w| w == &*pat)
                };
                return Ok(match hit {
                    Some(at) => vec![num(init + at + 1), num(init + at + pat.len())],
                    None => vec![Val::Nil],
                });
            }
            return first_match(it, &s, &pat, init, find);
        }
        "gmatch" | "gfind" => {
            let s = args.string(it, 0)?;
            let pat = args.string(it, 1)?;
            if pat.first() == Some(&b'^') {
                return Err(Fail::Unsupported);
            }
            let found = matches(it, &s, &pat, usize::MAX, false)?;
            let mut items = Vec::with_capacity(found.len());
            for (_, _, captures) in found {
                items.push(it.list(captures)?);
            }
            let mut state = Table::of_items(items);
            state.set(&Val::str("at"), Val::Num(1.0));
            let id = it.table(state)?;
            vec![Val::Builtin(Rc::from(format!("gmatch.{id}")))]
        }
        "gsub" => {
            let s = args.string(it, 0)?;
            let pat = args.string(it, 1)?;
            let most = args.integer(it, 3, Some(i64::MAX))?;
            let most = usize::try_from(most.max(0)).unwrap_or(usize::MAX);
            let replacement = args.get(2);
            let text = matches!(replacement, Val::Str(_) | Val::Num(_));
            let found = matches(it, &s, &pat, most, text)?;
            let count = found.len();
            let mut out = Vec::new();
            let mut done = 0;
            for (from, to, captures) in found {
                out.extend_from_slice(s.get(done..from).unwrap_or(&[]));
                let whole = s.get(from..to).unwrap_or(&[]);
                let value = match &replacement {
                    Val::Str(_) | Val::Num(_) => {
                        let r = args.string(it, 2)?;
                        // The replacement is read through for every match.
                        it.step(r.len() / STEP_ENTRIES)?;
                        let mut i = 0;
                        while let Some(&c) = r.get(i) {
                            i += 1;
                            if c != b'%' {
                                out.push(c);
                                continue;
                            }
                            let Some(&d) = r.get(i) else {
                                return Err(Fail::Unsupported);
                            };
                            i += 1;
                            match d {
                                b'0' => out.extend_from_slice(whole),
                                b'1'..=b'9' => {
                                    let Some(v) = captures.get(usize::from(d - b'1')) else {
                                        let fault = if captures.is_empty() {
                                            Fault::Unfinished
                                        } else {
                                            Fault::CaptureIndex
                                        };
                                        return Err(refused(it, Refused::Malformed(fault)));
                                    };
                                    match v {
                                        Val::Str(t) => out.extend_from_slice(t),
                                        Val::Num(n) => {
                                            out.extend_from_slice(format_g(*n, 14).as_bytes());
                                        }
                                        _ => return Err(Fail::Unsupported),
                                    }
                                }
                                other => out.push(other),
                            }
                            if out.len() > it.room() {
                                return Err(Fail::Budget);
                            }
                        }
                        None
                    }
                    Val::Table(t) => {
                        let key = captures.first().cloned().unwrap_or(Val::Nil);
                        Some(it.get_table(*t)?.get(&key))
                    }
                    f @ (Val::Function(_) | Val::Builtin(_)) => Some(
                        it.call(f, captures, false)?
                            .into_iter()
                            .next()
                            .unwrap_or(Val::Nil),
                    ),
                    _ => return Err(Fail::Unsupported),
                };
                match value {
                    None => {}
                    Some(v) if !v.truthy() => out.extend_from_slice(whole),
                    Some(Val::Str(t)) => out.extend_from_slice(&t),
                    Some(Val::Num(n)) => out.extend_from_slice(format_g(n, 14).as_bytes()),
                    Some(_) => return Err(Fail::Unsupported),
                }
                if out.len() > it.room() {
                    return Err(Fail::Budget);
                }
                done = to;
            }
            out.extend_from_slice(s.get(done..).unwrap_or(&[]));
            vec![it.string(&out)?, num(count)]
        }
        _ => return Err(Fail::Unsupported),
    })
}

/// Sorts `items` by merging, so that an inconsistent order cannot break anything.
fn sort(it: &mut Interp<'_>, items: Vec<Val>, comp: &Val) -> Run<Vec<Val>> {
    if items.len() < 2 {
        return Ok(items);
    }
    let mut left = items;
    let right = left.split_off(left.len() / 2);
    let left = sort(it, left, comp)?;
    let right = sort(it, right, comp)?;
    let mut out = Vec::with_capacity(left.len() + right.len());
    let (mut a, mut b) = (left.into_iter().peekable(), right.into_iter().peekable());
    while let (Some(x), Some(y)) = (a.peek().cloned(), b.peek().cloned()) {
        it.step(1)?;
        let take_right = match comp {
            Val::Nil => it.less(&y, &x, false)?,
            f => it
                .call(f, vec![y, x], false)?
                .first()
                .is_some_and(Val::truthy),
        };
        out.extend(if take_right { b.next() } else { a.next() });
    }
    out.extend(a);
    out.extend(b);
    Ok(out)
}

/// An argument that must be a function.
fn function(it: &Interp<'_>, args: &Args<'_>, i: usize) -> Run<Val> {
    match args.get(i) {
        f @ (Val::Function(_) | Val::Builtin(_)) => Ok(f),
        _ => Err(args.expected(it, i, "function")),
    }
}

fn table(it: &mut Interp<'_>, args: Args<'_>) -> Run<Vec<Val>> {
    let t = args.table(it, 0)?;
    Ok(match args.name {
        "insert" => {
            writable(it, t)?;
            let end = it.get_table(t)?.len().saturating_add(1);
            match args.values.len() {
                2 => it.set_raw(t, &num(end), args.get(1))?,
                3 => {
                    let at = args.integer(it, 1, None)?;
                    let end = i64::try_from(end).unwrap_or(i64::MAX);
                    let mut i = at.max(end);
                    while i > at {
                        it.step(1)?;
                        #[allow(clippy::cast_precision_loss)]
                        let (from, to) = (Val::Num((i - 1) as f64), Val::Num(i as f64));
                        let v = it.get_table(t)?.get(&from);
                        it.set_raw(t, &to, v)?;
                        i -= 1;
                    }
                    #[allow(clippy::cast_precision_loss)]
                    it.set_raw(t, &Val::Num(at as f64), args.get(2))?;
                }
                _ => {
                    return Err(match &it.spec.runtime.insert_arguments {
                        Some(text) => it.raise(text.as_bytes()),
                        None => Fail::Unsupported,
                    });
                }
            }
            Vec::new()
        }
        "remove" => {
            let end = it.get_table(t)?.len();
            let end = i64::try_from(end).unwrap_or(i64::MAX);
            let at = args.integer(it, 1, Some(end))?;
            if !(1..=end).contains(&at) {
                return Ok(Vec::new());
            }
            writable(it, t)?;
            #[allow(clippy::cast_precision_loss)]
            let key = |i: i64| Val::Num(i as f64);
            let removed = it.get_table(t)?.get(&key(at));
            for i in at..end {
                it.step(1)?;
                let v = it.get_table(t)?.get(&key(i + 1));
                it.set_raw(t, &key(i), v)?;
            }
            it.set_raw(t, &key(end), Val::Nil)?;
            vec![removed]
        }
        "getn" => vec![num(it.get_table(t)?.len())],
        "setn" => {
            let spec = texts(it)?;
            return Err(it.raise(spec.setn.as_bytes()));
        }
        "maxn" => {
            let mut largest = 0.0f64;
            let mut key = Val::Nil;
            loop {
                let Ok((pair, walked)) = it.get_table(t)?.next_counted(&key) else {
                    return Err(Fail::Unsupported);
                };
                it.step(walked / STEP_ENTRIES + 1)?;
                let Some((k, _)) = pair else { break };
                if let Val::Num(n) = k {
                    largest = largest.max(n);
                }
                key = k;
            }
            vec![Val::Num(largest)]
        }
        "foreach" => {
            let f = function(it, &args, 1)?;
            let mut key = Val::Nil;
            loop {
                let table = it.get_table(t)?;
                if table.unordered {
                    return Err(Fail::Unsupported);
                }
                let Ok((pair, walked)) = table.next_counted(&key) else {
                    return Err(Fail::Unsupported);
                };
                it.step(walked / STEP_ENTRIES + 1)?;
                let Some((k, v)) = pair else { break };
                key = k.clone();
                let out = it.call(&f, vec![k, v], false)?;
                if let Some(v) = out.into_iter().next().filter(|v| !matches!(v, Val::Nil)) {
                    return Ok(vec![v]);
                }
            }
            Vec::new()
        }
        "foreachi" => {
            let f = function(it, &args, 1)?;
            for i in 1..=it.get_table(t)?.len() {
                it.step(1)?;
                let v = it.get_table(t)?.get(&num(i));
                let out = it.call(&f, vec![num(i), v], false)?;
                if let Some(v) = out.into_iter().next().filter(|v| !matches!(v, Val::Nil)) {
                    return Ok(vec![v]);
                }
            }
            Vec::new()
        }
        "concat" => {
            let sep = if args.given(1) {
                args.string(it, 1)?
            } else {
                Rc::from(&b""[..])
            };
            let from = args.integer(it, 2, Some(1))?;
            let len = i64::try_from(it.get_table(t)?.len()).unwrap_or(i64::MAX);
            let to = args.integer(it, 3, Some(len))?;
            let mut out = Vec::new();
            let mut i = from;
            while i <= to {
                it.step(1)?;
                #[allow(clippy::cast_precision_loss)]
                let v = it.get_table(t)?.get(&Val::Num(i as f64));
                match v {
                    Val::Str(s) => {
                        it.scan(s.len())?;
                        out.extend_from_slice(&s);
                    }
                    Val::Num(n) => out.extend_from_slice(format_g(n, 14).as_bytes()),
                    other => {
                        let m = fill(
                            &it.spec.runtime.concat_value,
                            &[
                                ("type", other.type_name().as_bytes()),
                                ("index", i.to_string().as_bytes()),
                                ("function", b"concat"),
                            ],
                        );
                        return Err(it.raise(&m));
                    }
                }
                if i < to {
                    out.extend_from_slice(&sep);
                }
                if out.len() > it.room() {
                    return Err(Fail::Budget);
                }
                i = i.saturating_add(1);
                if i == i64::MAX {
                    break;
                }
            }
            vec![it.string(&out)?]
        }
        "sort" => {
            let items = sequence(it, t)?;
            if items.len() > 1 {
                writable(it, t)?;
            }
            let comp = args.get(1);
            // The library's own comparison is made outside the script's lines.
            let outer = std::mem::replace(&mut it.from_c, true);
            let sorted = sort(it, items, &comp);
            it.from_c = outer;
            let items = sorted?;
            for (i, v) in items.into_iter().enumerate() {
                it.set_raw(t, &num(i + 1), v)?;
            }
            Vec::new()
        }
        _ => return Err(Fail::Unsupported),
    })
}

/// `math.random` and `math.randomseed`: the server's `drand48`, one for every script.
fn random(it: &mut Interp<'_>, args: Args<'_>) -> Run<Vec<Val>> {
    /// `RAND_MAX`, and what the reference takes the generator's numbers modulo.
    const MAX: u64 = 2_147_483_647;
    let spec = texts(it)?;
    let state = it.host.random_state().unwrap_or(spec.random_state);
    let next = state.wrapping_mul(0x5_DEEC_E66D).wrapping_add(0xB) & 0xffff_ffff_ffff;
    it.host.set_random_state(next);
    #[allow(clippy::cast_precision_loss)]
    let r = ((next >> 17) % MAX) as f64 / MAX as f64;
    // `luaL_checkint` keeps 32 bits.
    #[allow(clippy::cast_possible_truncation)]
    let int = |it: &Interp<'_>, i: usize| args.integer(it, i, None).map(|n| n as i32);
    let empty = |it: &Interp<'_>, i: usize| Err(args.bad(it, i, spec.empty_interval.as_bytes()));
    Ok(vec![Val::Num(match args.count() {
        0 => r,
        1 => {
            let upper = int(it, 0)?;
            if upper < 1 {
                return empty(it, 0);
            }
            (r * f64::from(upper)).floor() + 1.0
        }
        2 => {
            let (lower, upper) = (int(it, 0)?, int(it, 1)?);
            if lower > upper {
                return empty(it, 1);
            }
            let size = upper.wrapping_sub(lower).wrapping_add(1);
            (r * f64::from(size)).floor() + f64::from(lower)
        }
        _ => return Err(it.raise(spec.random_arguments.as_bytes())),
    })])
}

/// The fraction and the exponent of a finite number, `frexp`.
fn frexp(x: f64) -> (f64, i64) {
    if x == 0.0 {
        return (x, 0);
    }
    let (bits, shift) = match x.to_bits() {
        b if b >> 52 & 0x7ff == 0 => ((x * 18_014_398_509_481_984.0).to_bits(), 54),
        b => (b, 0),
    };
    let exponent = i64::try_from(bits >> 52 & 0x7ff).unwrap_or(0) - 1022 - shift;
    let fraction = f64::from_bits(bits & !(0x7ff << 52) | 1022 << 52);
    (fraction, exponent)
}

fn math(it: &mut Interp<'_>, args: Args<'_>) -> Run<Vec<Val>> {
    match args.name {
        "random" => return random(it, args),
        "randomseed" => {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let seed = args.integer(it, 0, None)? as u32;
            it.host.set_random_state(u64::from(seed) << 16 | 0x330E);
            return Ok(Vec::new());
        }
        _ => {}
    }
    let x = args.number(it, 0)?;
    #[allow(clippy::cast_precision_loss)]
    Ok(vec![Val::Num(match args.name {
        "floor" => x.floor(),
        "ceil" => x.ceil(),
        "abs" => x.abs(),
        "sqrt" => x.sqrt(),
        "pow" => x.powf(args.number(it, 1)?),
        "fmod" | "mod" => x % args.number(it, 1)?,
        "max" | "min" => {
            let mut best = x;
            for i in 1..args.count() {
                let v = args.number(it, i)?;
                if (args.name == "max" && v > best) || (args.name == "min" && v < best) {
                    best = v;
                }
            }
            best
        }
        "modf" => {
            let whole = x.trunc();
            let fraction = if x.is_infinite() {
                0.0f64.copysign(x)
            } else {
                (x - whole).copysign(x)
            };
            return Ok(vec![Val::Num(whole), Val::Num(fraction)]);
        }
        "frexp" => {
            // The exponent of an infinity or a NaN is whatever was in memory.
            if !x.is_finite() {
                return Err(Fail::Unsupported);
            }
            let (fraction, exponent) = frexp(x);
            return Ok(vec![Val::Num(fraction), Val::Num(exponent as f64)]);
        }
        "ldexp" => {
            let e = args.integer(it, 1, None)?.clamp(-2200, 2200);
            // In two steps, so that neither factor leaves the range first.
            let e = i32::try_from(e).unwrap_or(0);
            x * 2f64.powi(e / 2) * 2f64.powi(e - e / 2)
        }
        "exp" => x.exp(),
        "log" => x.ln(),
        "log10" => x.log10(),
        "deg" => x / (std::f64::consts::PI / 180.0),
        "rad" => x * (std::f64::consts::PI / 180.0),
        "sin" => x.sin(),
        "cos" => x.cos(),
        "tan" => x.tan(),
        "asin" => x.asin(),
        "acos" => x.acos(),
        "atan" => x.atan(),
        "atan2" => x.atan2(args.number(it, 1)?),
        "sinh" => x.sinh(),
        "cosh" => x.cosh(),
        "tanh" => x.tanh(),
        _ => return Err(Fail::Unsupported),
    })])
}

/// A number as `lua-bitop` reads it: rounded, modulo 2³².
fn to_bit(n: f64) -> i32 {
    if !n.is_finite() {
        return 0;
    }
    let m = n.round_ties_even().rem_euclid(4_294_967_296.0);
    (m as u32) as i32
}

fn bit(it: &mut Interp<'_>, args: Args<'_>) -> Run<Vec<Val>> {
    let x = to_bit(args.number(it, 0)?);
    let out = match args.name {
        "tobit" => x,
        "bnot" => !x,
        "bswap" => x.swap_bytes(),
        "band" | "bor" | "bxor" => {
            let mut r = x;
            for i in 1..args.values.len() {
                let v = to_bit(args.number(it, i)?);
                r = match args.name {
                    "band" => r & v,
                    "bor" => r | v,
                    _ => r ^ v,
                };
            }
            r
        }
        "lshift" | "rshift" | "arshift" | "rol" | "ror" => {
            let n = (to_bit(args.number(it, 1)?) & 31) as u32;
            match args.name {
                "lshift" => ((x as u32) << n) as i32,
                "rshift" => ((x as u32) >> n) as i32,
                "arshift" => x >> n,
                "rol" => x.rotate_left(n),
                _ => x.rotate_right(n),
            }
        }
        "tohex" => {
            let n = if args.given(1) {
                to_bit(args.number(it, 1)?)
            } else {
                8
            };
            let upper = n < 0;
            let digits = n.unsigned_abs().min(8) as usize;
            let mut s = format!("{:08x}", x as u32);
            if upper {
                s.make_ascii_uppercase();
            }
            let tail = s.get(8 - digits..).unwrap_or("").to_owned();
            return Ok(vec![it.string(tail.as_bytes())?]);
        }
        _ => return Err(Fail::Unsupported),
    };
    Ok(vec![Val::Num(f64::from(out))])
}

/// The value a reply of a command is to a script, as RESP2 gives it.
fn from_reply(it: &mut Interp<'_>, v: &Value, depth: u32) -> Run<Val> {
    if depth > 16 {
        return Err(Fail::Unsupported);
    }
    it.step(1)?;
    Ok(match v {
        Value::Integer(n) =>
        {
            #[allow(clippy::cast_precision_loss)]
            Val::Num(*n as f64)
        }
        Value::Bulk(b) => it.string(b)?,
        Value::NullBulk | Value::NullArray => Val::Bool(false),
        Value::Simple(s) => it.field_table("ok", s)?,
        Value::Error(s) => it.field_table("err", s)?,
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len().min(1024));
            for item in items {
                out.push(from_reply(it, item, depth + 1)?);
            }
            it.list(out)?
        }
        _ => return Err(Fail::Unsupported),
    })
}

/// `redis.call` and `redis.pcall`.
fn command(it: &mut Interp<'_>, args: Args<'_>, protected: bool) -> Run<Vec<Val>> {
    let refuse = |it: &mut Interp<'_>, text: String| -> Run<Vec<Val>> {
        if protected {
            Ok(vec![it.error_table(text.as_bytes())?])
        } else {
            Err(it.raise_reply(&text))
        }
    };
    if args.values.is_empty() {
        let text = it.spec.server.no_arguments.clone();
        return refuse(it, text);
    }
    let mut words = Vec::with_capacity(args.values.len());
    for v in &args.values {
        words.push(match v {
            Val::Str(s) => Bytes::copy_from_slice(s),
            Val::Num(n) if !n.is_nan() => Bytes::from(format_shortest(*n)),
            _ => {
                let text = it.spec.server.bad_argument_type.clone();
                return refuse(it, text);
            }
        });
    }
    if it.resp3 {
        return Err(Fail::Unsupported);
    }
    it.step(words.len().saturating_add(32))?;
    it.scan(words.iter().map(Bytes::len).sum())?;
    // A command takes its own time: none is started past the deadline.
    it.check_time()?;
    let reply = match it.host.call(words) {
        Ok(v) => v,
        Err(Refusal::Unsupported) => return Err(Fail::Unsupported),
        Err(r) => {
            let s = &it.spec.server;
            let text = match r {
                Refusal::UnknownCommand => &s.unknown_command,
                Refusal::WrongArguments => &s.wrong_arguments,
                Refusal::NotAllowed => &s.not_allowed,
                Refusal::WriteReadOnly => &s.write_read_only,
                Refusal::Unsupported => return Err(Fail::Unsupported),
            }
            .clone();
            return refuse(it, text);
        }
    };
    it.charge(reply.payload_len())?;
    let value = from_reply(it, &reply, 0)?;
    if !protected && matches!(reply, Value::Error(_)) {
        return Err(Fail::Raise {
            value,
            line: it.line,
        });
    }
    Ok(vec![value])
}

/// `redis.acl_check_cmd`: whether the user may run a command line.
fn allowed(it: &mut Interp<'_>, args: Args<'_>) -> Run<Vec<Val>> {
    let fail = |it: &mut Interp<'_>, text: String| Err(it.raise_reply(&text));
    if args.values.is_empty() {
        let text = it.spec.server.no_arguments.clone();
        return fail(it, text);
    }
    let mut words = Vec::with_capacity(args.values.len());
    for v in &args.values {
        words.push(match v {
            Val::Str(s) => Bytes::copy_from_slice(s),
            Val::Num(n) if !n.is_nan() => Bytes::from(format_shortest(*n)),
            _ => {
                let text = it.spec.server.bad_argument_type.clone();
                return fail(it, text);
            }
        });
    }
    it.step(words.len().saturating_add(32))?;
    it.scan(words.iter().map(Bytes::len).sum())?;
    it.check_time()?;
    let text = match it.host.allowed(&words) {
        Ok(yes) => return Ok(vec![Val::Bool(yes)]),
        Err(Refusal::UnknownCommand) => it.spec.server.acl_check_command.clone(),
        Err(Refusal::WrongArguments) => it.spec.server.acl_check_arguments.clone(),
        Err(_) => None,
    };
    match text {
        Some(text) => fail(it, text),
        None => Err(Fail::Unsupported),
    }
}

/// The text of `redis.error_reply`: a code is added when there is none.
fn error_text(m: &[u8]) -> Vec<u8> {
    let rest = m.strip_prefix(b"-").unwrap_or(m);
    if rest.contains(&b' ') {
        rest.to_vec()
    } else {
        [b"ERR ".as_slice(), rest].concat()
    }
}

/// Calls `f` and catches what it raises: `Err` holds the error value.
fn protected(it: &mut Interp<'_>, f: &Val, args: Vec<Val>) -> Run<Result<Vec<Val>, Val>> {
    if !it.callable(f) {
        let what = fill(
            &it.spec.runtime.value,
            &[("type", f.type_name().as_bytes())],
        );
        let text = fill(&it.spec.runtime.call, &[("what", &what)]);
        return Ok(Err(it.string(&text)?));
    }
    let line = it.line;
    let saved = it.mark();
    match it.call(f, args, false) {
        Ok(v) => Ok(Ok(v)),
        Err(Fail::Raise { value, .. }) => {
            it.restore(saved);
            it.line = line;
            Ok(Err(value))
        }
        Err(other) => Err(other),
    }
}

fn redis(it: &mut Interp<'_>, args: Args<'_>) -> Run<Vec<Val>> {
    let fail = |it: &mut Interp<'_>, text: String| Err(it.raise_reply(&text));
    Ok(match args.name {
        "call" => return command(it, args, false),
        "pcall" => return command(it, args, true),
        "error_reply" | "status_reply" => {
            let text = match (args.values.len(), args.values.first()) {
                (1, Some(Val::Str(s))) => Some(Rc::clone(s)),
                _ => None,
            };
            match text {
                None => {
                    let text = it.spec.server.reply_type.clone();
                    vec![it.error_table(text.as_bytes())?]
                }
                Some(s) if args.name == "status_reply" => vec![it.field_table("ok", &s)?],
                Some(s) => vec![it.error_table(&error_text(&s))?],
            }
        }
        "sha1hex" => {
            if args.values.len() != 1 {
                let text = it.spec.server.sha1_arguments.clone();
                return fail(it, text);
            }
            let s = match args.get(0) {
                Val::Str(s) => s.to_vec(),
                Val::Num(n) if !n.is_nan() => format_g(n, 14).into_bytes(),
                _ => Vec::new(),
            };
            it.step(s.len() / 64)?;
            let sha = hex::encode(<sha1::Sha1 as sha1::Digest>::digest(&s));
            vec![it.string(sha.as_bytes())?]
        }
        "log" => {
            if args.values.len() < 2 {
                let text = it.spec.server.log_arguments.clone();
                return fail(it, text);
            }
            let level = args.integer(it, 0, None)?;
            if !(0..=3).contains(&level) {
                let text = it.spec.server.log_level.clone();
                return fail(it, text);
            }
            Vec::new()
        }
        "setresp" => {
            match args.integer(it, 0, None)? {
                2 => it.resp3 = false,
                3 => it.resp3 = true,
                _ => {
                    let text = it.spec.server.resp_version.clone();
                    return fail(it, text);
                }
            }
            Vec::new()
        }
        "acl_check_cmd" => return allowed(it, args),
        "replicate_commands" => vec![Val::Bool(true)],
        "set_repl" => {
            let refused = if args.count() == 1 {
                // As the server reads it: whole, and what is no number is zero.
                let flags = match args.get(0) {
                    Val::Num(n) => n.trunc(),
                    Val::Str(s) => std::str::from_utf8(&s)
                        .ok()
                        .and_then(|s| s.trim().parse::<f64>().ok())
                        .map_or(0.0, f64::trunc),
                    _ => 0.0,
                };
                let known = (0.0..=3.0).contains(&flags);
                it.spec.server.repl_flags.clone().filter(|_| !known)
            } else {
                it.spec.server.repl_arguments.clone()
            };
            if let Some(text) = refused {
                return fail(it, text);
            }
            Vec::new()
        }
        "register_function" => {
            it.register(args.values)?;
            Vec::new()
        }
        _ => return Err(Fail::Unsupported),
    })
}

fn cjson(it: &mut Interp<'_>, args: Args<'_>) -> Run<Vec<Val>> {
    if !matches!(args.name, "encode" | "decode") {
        return Err(Fail::Unsupported);
    }
    let spec = &texts(it)?.json;
    if args.count() != 1 {
        return Err(args.bad(it, 0, spec.arguments.as_bytes()));
    }
    Ok(vec![if args.name == "encode" {
        let out = json::encode(it, &args.get(0), spec)?;
        it.string(&out)?
    } else {
        let s = args.string(it, 0)?;
        it.step(s.len() / 8)?;
        json::decode(it, &s, spec)?
    }])
}
