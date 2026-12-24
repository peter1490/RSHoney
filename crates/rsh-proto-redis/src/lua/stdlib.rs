//! The functions of the sandbox that are run. One the sandbox has and this module does not
//! makes the script a miss.

use std::rc::Rc;

use bytes::Bytes;

use super::interp::{Fail, Interp, Run};
use super::json;
use super::pattern::{Matcher, Piece, Refused};
use super::value::{Table, Val, format_g, format_shortest};
use super::{Refusal, fill};
use crate::resp::Value;

/// `LUAI_MAXCSTACK`: the most values `unpack` gives.
const MAX_UNPACK: i64 = 7999;
/// Steps a pattern may take in one call.
const PATTERN_STEPS: u64 = 100_000;

/// The arguments of one call.
struct Args<'a> {
    /// The name the function is known by.
    name: &'a str,
    values: Vec<Val>,
}

impl Args<'_> {
    fn get(&self, i: usize) -> Val {
        self.values.get(i).cloned().unwrap_or(Val::Nil)
    }

    fn given(&self, i: usize) -> bool {
        !matches!(self.values.get(i), None | Some(Val::Nil))
    }

    fn bad(&self, it: &Interp<'_>, i: usize, detail: &[u8]) -> Fail {
        let m = fill(
            &it.spec.runtime.bad_argument,
            &[
                ("index", (i + 1).to_string().as_bytes()),
                ("function", self.name.as_bytes()),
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

    fn string(&self, it: &Interp<'_>, i: usize) -> Run<Rc<[u8]>> {
        match self.values.get(i) {
            Some(Val::Str(s)) => Ok(Rc::clone(s)),
            Some(Val::Num(n)) if !n.is_nan() => Ok(Rc::from(format_g(*n, 14).as_bytes())),
            _ => Err(self.expected(it, i, "string")),
        }
    }

    fn number(&self, it: &Interp<'_>, i: usize) -> Run<f64> {
        self.values
            .get(i)
            .and_then(Interp::coerce)
            .ok_or_else(|| self.expected(it, i, "number"))
    }

    /// An integer argument, truncated as C converts it; `default` when absent.
    fn integer(&self, it: &Interp<'_>, i: usize, default: Option<i64>) -> Run<i64> {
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

fn writable(it: &mut Interp<'_>, t: usize) -> Run<()> {
    if it.get_table(t)?.readonly {
        let m = it.spec.runtime.readonly.clone();
        return Err(it.raise(m.as_bytes()));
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
    let (lib, name) = full.split_once('.').unwrap_or(("", full));
    let args = Args { name, values };
    match lib {
        "" => base(it, args, from_lua),
        "string" => string(it, args),
        "table" => table(it, args),
        "math" => math(it, args),
        "redis" => redis(it, args),
        "bit" => bit(it, args),
        "cjson" => cjson(it, args),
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

fn base(it: &mut Interp<'_>, args: Args<'_>, from_lua: bool) -> Run<Vec<Val>> {
    Ok(match args.name {
        "tostring" if !args.values.is_empty() => vec![match args.get(0) {
            Val::Nil => Val::str("nil"),
            Val::Bool(b) => Val::str(if b { "true" } else { "false" }),
            Val::Num(n) if !n.is_nan() => Val::str(format_g(n, 14)),
            v @ Val::Str(_) => v,
            // The reference writes an address.
            _ => return Err(Fail::Unsupported),
        }],
        "tonumber" if !args.values.is_empty() => {
            let base = args.integer(it, 1, Some(10))?;
            if base == 10 {
                vec![Interp::coerce(&args.get(0)).map_or(Val::Nil, Val::Num)]
            } else {
                let base = u32::try_from(base)
                    .ok()
                    .filter(|b| (2..=36).contains(b))
                    .ok_or(Fail::Unsupported)?;
                let s = args.string(it, 0)?;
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
        "type" if !args.values.is_empty() => vec![Val::str(args.get(0).type_name())],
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
                    Some(at) => it.positioned(at, &m),
                    None => it.string(&m)?,
                },
                _ => v,
            };
            return Err(Fail::Raise { value, line });
        }
        "assert" if !args.values.is_empty() => {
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
            if !matches!(f, Val::Function(_) | Val::Builtin(_)) {
                return Err(Fail::Unsupported);
            }
            let line = it.line;
            let saved = it.mark();
            match it.call(&f, rest, false) {
                Ok(mut v) => {
                    v.insert(0, Val::Bool(true));
                    v
                }
                Err(Fail::Raise { value, .. }) => {
                    it.restore(saved);
                    it.line = line;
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
                Err(other) => return Err(other),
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
            let table = it.get_table(t)?;
            if !table.ordered() {
                return Err(Fail::Unsupported);
            }
            match table.next(&args.get(1)) {
                Ok(Some((k, v))) => vec![k, v],
                Ok(None) => vec![Val::Nil],
                Err(()) => return Err(Fail::Unsupported),
            }
        }
        "select" if !args.values.is_empty() => {
            let rest = args.values.len() - 1;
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
                    return Err(Fail::Unsupported);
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
        while let Some(&flag) = f.get(i) {
            match flag {
                b'-' => left = true,
                b'0' => zero = true,
                b'+' | b' ' | b'#' => return Err(Fail::Unsupported),
                _ => break,
            }
            i += 1;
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
        let pad = width.saturating_sub(body.len());
        if left {
            out.extend_from_slice(&body);
            out.extend(std::iter::repeat_n(b' ', pad));
        } else if zero && numeric {
            let sign = usize::from(body.first() == Some(&b'-'));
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

fn refused(r: Refused) -> Fail {
    match r {
        Refused::Malformed => Fail::Unsupported,
        Refused::Budget => Fail::Budget,
    }
}

fn piece(it: &mut Interp<'_>, p: &Piece<'_>) -> Run<Val> {
    match p {
        Piece::Text(t) => it.string(t),
        Piece::Position(n) => Ok(num(*n)),
    }
}

/// Every match of `pat` in `s`: `(start, end, captures)`.
type Found = Vec<(usize, usize, Vec<Val>)>;

fn matches(it: &mut Interp<'_>, s: &[u8], pat: &[u8], most: usize) -> Run<Found> {
    let anchored = pat.first() == Some(&b'^');
    let from = usize::from(anchored);
    let mut m = Matcher::new(s, pat, PATTERN_STEPS);
    let mut found = Vec::new();
    let mut at = 0usize;
    while found.len() < most {
        let end = m.at(at, from).map_err(refused)?;
        if let Some(end) = end {
            let pieces = m.pieces(Some((at, end))).map_err(refused)?;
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
    let used = PATTERN_STEPS.saturating_sub(m.steps);
    it.step(usize::try_from(used / 16).unwrap_or(usize::MAX))?;
    Ok(found)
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
            let special = pat.iter().any(|c| b"^$*+?.([%-".contains(c));
            if find && (args.get(3).truthy() || !special) {
                let hit = if pat.is_empty() {
                    Some(0)
                } else {
                    it.step(s.len().saturating_mul(pat.len()) / 64)?;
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
            let rest = s.get(init..).unwrap_or(&[]);
            let anchored = pat.first() == Some(&b'^');
            let mut m = Matcher::new(rest, &pat, PATTERN_STEPS);
            let mut at = 0;
            loop {
                if let Some(end) = m.at(at, usize::from(anchored)).map_err(refused)? {
                    let whole = (!find).then_some((at, end));
                    let pieces = m.pieces(whole).map_err(refused)?;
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
                    return Ok(out);
                }
                at += 1;
                if anchored || at > rest.len() {
                    return Ok(vec![Val::Nil]);
                }
            }
        }
        "gmatch" => {
            let s = args.string(it, 0)?;
            let pat = args.string(it, 1)?;
            if pat.first() == Some(&b'^') {
                return Err(Fail::Unsupported);
            }
            let found = matches(it, &s, &pat, usize::MAX)?;
            let mut items = Vec::with_capacity(found.len());
            for (_, _, captures) in found {
                items.push(it.list(captures)?);
            }
            let mut state = Table {
                array: items,
                ..Table::default()
            };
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
            let found = matches(it, &s, &pat, most)?;
            let count = found.len();
            let mut out = Vec::new();
            let mut done = 0;
            for (from, to, captures) in found {
                out.extend_from_slice(s.get(done..from).unwrap_or(&[]));
                let whole = s.get(from..to).unwrap_or(&[]);
                let value = match &replacement {
                    Val::Str(_) | Val::Num(_) => {
                        let r = args.string(it, 2)?;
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
                                    let v = captures
                                        .get(usize::from(d - b'1'))
                                        .ok_or(Fail::Unsupported)?;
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
                _ => return Err(Fail::Unsupported),
            }
            Vec::new()
        }
        "remove" => {
            writable(it, t)?;
            let end = it.get_table(t)?.len();
            let end = i64::try_from(end).unwrap_or(i64::MAX);
            let at = args.integer(it, 1, Some(end))?;
            if !(1..=end).contains(&at) {
                return Ok(Vec::new());
            }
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
                    Val::Str(s) => out.extend_from_slice(&s),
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
            writable(it, t)?;
            let items = sequence(it, t)?;
            let comp = args.get(1);
            let items = sort(it, items, &comp)?;
            for (i, v) in items.into_iter().enumerate() {
                it.set_raw(t, &num(i + 1), v)?;
            }
            Vec::new()
        }
        _ => return Err(Fail::Unsupported),
    })
}

fn math(it: &mut Interp<'_>, args: Args<'_>) -> Run<Vec<Val>> {
    let x = args.number(it, 0)?;
    Ok(vec![Val::Num(match args.name {
        "floor" => x.floor(),
        "ceil" => x.ceil(),
        "abs" => x.abs(),
        "sqrt" => x.sqrt(),
        "pow" => x.powf(args.number(it, 1)?),
        "fmod" => x % args.number(it, 1)?,
        "max" | "min" => {
            let mut best = x;
            for i in 1..args.values.len() {
                let v = args.number(it, i)?;
                if (args.name == "max" && v > best) || (args.name == "min" && v < best) {
                    best = v;
                }
            }
            best
        }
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
        "set_repl" => Vec::new(),
        "register_function" => {
            it.register(args.values)?;
            Vec::new()
        }
        _ => return Err(Fail::Unsupported),
    })
}

fn cjson(it: &mut Interp<'_>, args: Args<'_>) -> Run<Vec<Val>> {
    Ok(match args.name {
        "encode" if args.values.len() == 1 => {
            let mut out = Vec::new();
            json::encode(it, &args.get(0), &mut out, 0)?;
            vec![it.string(&out)?]
        }
        "decode" if args.values.len() == 1 => {
            let s = args.string(it, 0)?;
            it.step(s.len() / 8)?;
            vec![json::decode(it, &s)?]
        }
        _ => return Err(Fail::Unsupported),
    })
}
