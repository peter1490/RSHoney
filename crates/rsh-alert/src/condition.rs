//! Single-event conditions: field operators and boolean combinators.
//!
//! See `RULES.md` for the language. Conditions are compiled once at load time (paths parsed,
//! CIDRs validated, regular expressions compiled with size limits) and evaluated without
//! allocation-heavy work on the hot path. Every evaluation is bounded: at most
//! `max_values` values per path and `max_field_bytes` bytes of any string are examined, and
//! the `regex` engine runs in time linear in its input.

use std::net::IpAddr;

use regex::{Regex, RegexBuilder};
use serde_json::{Number, Value};

use crate::error::LoadIssue;
use crate::path::{FieldPath, floor_char_boundary};
use crate::time::{Millis, Timestamp, parse_duration};

/// Maximum nesting depth of a condition.
pub const MAX_DEPTH: usize = 32;
/// Maximum number of leaves in one condition tree.
pub const MAX_LEAVES: usize = 1_024;
/// Maximum number of operands in a list operator (`in`, `cidr`, `prefix`…).
pub const MAX_LIST: usize = 10_000;
/// Maximum length of a regular-expression pattern.
pub const MAX_REGEX_LEN: usize = 4_096;
/// Compiled-program size limit for each regular expression.
pub const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Bounds and reference time for one evaluation.
#[derive(Clone, Copy, Debug)]
pub struct EvalCtx {
    /// Reference time for `older_than` / `newer_than` (the event's own time).
    pub event_time: Timestamp,
    /// Maximum values examined per path.
    pub max_values: usize,
    /// Maximum bytes of a string examined by string operators.
    pub max_field_bytes: usize,
}

impl Default for EvalCtx {
    fn default() -> Self {
        Self {
            event_time: Timestamp(0),
            max_values: 256,
            max_field_bytes: 65_536,
        }
    }
}

/// A compiled condition.
#[derive(Clone, Debug)]
pub enum Condition {
    /// Constant.
    Const(bool),
    /// Every child matches (true when empty is rejected at load).
    All(Vec<Condition>),
    /// At least one child matches.
    Any(Vec<Condition>),
    /// The child does not match.
    Not(Box<Condition>),
    /// A field test.
    Leaf(Box<Leaf>),
}

/// A field test.
#[derive(Clone, Debug)]
pub struct Leaf {
    /// Field tested.
    pub path: FieldPath,
    /// Operator.
    pub op: Op,
    /// Case-insensitive string comparison.
    pub ci: bool,
}

/// A scalar operand.
#[derive(Clone, Debug, PartialEq)]
pub enum Scalar {
    /// String (lower-cased at load when `ci` is set).
    Str(String),
    /// Number.
    Num(Number),
    /// Boolean.
    Bool(bool),
}

/// An IP network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parses `a.b.c.d/n`, `x::/n` or a bare address (host route).
    pub fn parse(s: &str) -> Result<Self, String> {
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a
            .trim()
            .parse()
            .map_err(|_| format!("{s:?} is not an IP address or network"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            None => max,
            Some(p) => p
                .trim()
                .parse::<u8>()
                .ok()
                .filter(|v| *v <= max)
                .ok_or_else(|| format!("{s:?}: prefix length must be 0..={max}"))?,
        };
        Ok(Self { addr, prefix })
    }

    /// True when `ip` is inside the network. IPv4-mapped IPv6 addresses match IPv4 networks.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                (u32::from(n) & mask) == (u32::from(a) & mask)
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                (u128::from(n) & mask) == (u128::from(a) & mask)
            }
            _ => false,
        }
    }
}

/// Operators.
#[derive(Clone, Debug)]
pub enum Op {
    /// Equal (any value).
    Eq(Scalar),
    /// Not equal: no value equals.
    Ne(Scalar),
    /// Some value is in the set.
    In(Vec<Scalar>),
    /// No value is in the set.
    NotIn(Vec<Scalar>),
    /// Some value is an IP inside one of the networks.
    Cidr(Vec<Cidr>),
    /// Some string value starts with one of the operands.
    Prefix(Vec<String>),
    /// Some string value ends with one of the operands.
    Suffix(Vec<String>),
    /// Some string value contains one of the operands.
    Contains(Vec<String>),
    /// Some string value matches the expression (unanchored search).
    Regex(Box<Regex>),
    /// Some numeric value is greater.
    Gt(f64),
    /// Greater or equal.
    Gte(f64),
    /// Less.
    Lt(f64),
    /// Less or equal.
    Lte(f64),
    /// Some RFC 3339 value is strictly before the instant.
    Before(Timestamp),
    /// Some RFC 3339 value is strictly after the instant.
    After(Timestamp),
    /// Some RFC 3339 value is at least this long before the event time.
    OlderThan(Millis),
    /// Some RFC 3339 value is less than this long before the event time (or after it).
    NewerThan(Millis),
    /// The path resolves (or does not resolve) to a non-null value.
    Exists(bool),
}

const OPERATORS: &str = "eq, ne, in, not_in, cidr, prefix, suffix, contains, regex, gt, gte, \
lt, lte, before, after, older_than, newer_than, exists";

impl Condition {
    /// Evaluates against `doc`.
    pub fn eval(&self, doc: &Value, ctx: &EvalCtx) -> bool {
        match self {
            Condition::Const(b) => *b,
            Condition::All(cs) => cs.iter().all(|c| c.eval(doc, ctx)),
            Condition::Any(cs) => cs.iter().any(|c| c.eval(doc, ctx)),
            Condition::Not(c) => !c.eval(doc, ctx),
            Condition::Leaf(l) => l.eval(doc, ctx),
        }
    }

    /// Every field path the condition reads, in order of appearance.
    pub fn fields(&self) -> Vec<String> {
        let mut out = Vec::new();
        self.collect_fields(&mut out);
        out
    }

    fn collect_fields(&self, out: &mut Vec<String>) {
        match self {
            Condition::Const(_) => {}
            Condition::All(cs) | Condition::Any(cs) => {
                for c in cs {
                    c.collect_fields(out);
                }
            }
            Condition::Not(c) => c.collect_fields(out),
            Condition::Leaf(l) => {
                let p = l.path.as_str().to_owned();
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }

    /// Compiles a condition from its JSON form. `loc` names where it is in the document.
    pub fn compile(v: &Value, loc: &str) -> Result<Condition, LoadIssue> {
        let mut leaves = 0usize;
        compile_at(v, loc, 0, &mut leaves)
    }
}

impl Leaf {
    fn eval(&self, doc: &Value, ctx: &EvalCtx) -> bool {
        let values = self.path.resolve(doc, ctx.max_values);
        match &self.op {
            Op::Exists(b) => !values.is_empty() == *b,
            Op::Ne(s) => !values.iter().any(|v| self.scalar_eq(v, s, ctx)),
            Op::NotIn(set) => !values
                .iter()
                .any(|v| set.iter().any(|s| self.scalar_eq(v, s, ctx))),
            op => values.iter().any(|v| self.test(op, v, ctx)),
        }
    }

    fn test(&self, op: &Op, v: &Value, ctx: &EvalCtx) -> bool {
        match op {
            Op::Eq(s) => self.scalar_eq(v, s, ctx),
            Op::In(set) => set.iter().any(|s| self.scalar_eq(v, s, ctx)),
            Op::Cidr(nets) => match v.as_str() {
                Some(s) if s.len() <= 64 => match s.trim().parse::<IpAddr>() {
                    Ok(ip) => nets.iter().any(|n| n.contains(ip)),
                    Err(_) => false,
                },
                _ => false,
            },
            Op::Prefix(ops) => self.with_str(v, ctx, |s| ops.iter().any(|o| s.starts_with(o))),
            Op::Suffix(ops) => self.with_str(v, ctx, |s| ops.iter().any(|o| s.ends_with(o))),
            Op::Contains(ops) => {
                self.with_str(v, ctx, |s| ops.iter().any(|o| s.contains(o.as_str())))
            }
            Op::Regex(re) => match v.as_str() {
                Some(s) => re.is_match(&s[..floor_char_boundary(s, ctx.max_field_bytes)]),
                None => false,
            },
            Op::Gt(n) => num(v).is_some_and(|x| x > *n),
            Op::Gte(n) => num(v).is_some_and(|x| x >= *n),
            Op::Lt(n) => num(v).is_some_and(|x| x < *n),
            Op::Lte(n) => num(v).is_some_and(|x| x <= *n),
            Op::Before(t) => ts(v).is_some_and(|x| x < *t),
            Op::After(t) => ts(v).is_some_and(|x| x > *t),
            Op::OlderThan(d) => ts(v).is_some_and(|x| ctx.event_time.since(x) >= *d),
            Op::NewerThan(d) => ts(v).is_some_and(|x| ctx.event_time.since(x) < *d),
            Op::Exists(_) | Op::Ne(_) | Op::NotIn(_) => false,
        }
    }

    fn with_str(&self, v: &Value, ctx: &EvalCtx, f: impl Fn(&str) -> bool) -> bool {
        let Some(s) = v.as_str() else {
            return false;
        };
        let s = &s[..floor_char_boundary(s, ctx.max_field_bytes)];
        if self.ci { f(&s.to_lowercase()) } else { f(s) }
    }

    fn scalar_eq(&self, v: &Value, s: &Scalar, ctx: &EvalCtx) -> bool {
        match (v, s) {
            (Value::String(a), Scalar::Str(b)) => {
                if a.len() > ctx.max_field_bytes {
                    return false;
                }
                if self.ci {
                    a.to_lowercase() == *b
                } else {
                    a == b
                }
            }
            (Value::Bool(a), Scalar::Bool(b)) => a == b,
            (Value::Number(a), Scalar::Num(b)) => num_eq(a, b),
            _ => false,
        }
    }
}

fn num(v: &Value) -> Option<f64> {
    v.as_f64().filter(|f| f.is_finite())
}

fn num_eq(a: &Number, b: &Number) -> bool {
    if let (Some(x), Some(y)) = (a.as_i64(), b.as_i64()) {
        return x == y;
    }
    if let (Some(x), Some(y)) = (a.as_u64(), b.as_u64()) {
        return x == y;
    }
    match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

fn ts(v: &Value) -> Option<Timestamp> {
    v.as_str().and_then(Timestamp::parse_rfc3339)
}

fn compile_at(
    v: &Value,
    loc: &str,
    depth: usize,
    leaves: &mut usize,
) -> Result<Condition, LoadIssue> {
    if depth > MAX_DEPTH {
        return Err(LoadIssue::new(
            loc,
            format!("condition nested deeper than {MAX_DEPTH} levels"),
        ));
    }
    match v {
        Value::Bool(b) => Ok(Condition::Const(*b)),
        Value::Object(map) => {
            if map.is_empty() {
                return Err(LoadIssue::new(loc, "empty condition"));
            }
            // Combinators.
            for comb in ["all", "any", "not"] {
                if let Some(child) = map.get(comb) {
                    if map.len() != 1 {
                        let others: Vec<&str> = map
                            .keys()
                            .filter(|k| k.as_str() != comb)
                            .map(String::as_str)
                            .collect();
                        return Err(LoadIssue::new(
                            loc,
                            format!(
                                "`{comb}` must be the only key of its condition; found also {others:?}"
                            ),
                        ));
                    }
                    let here = format!("{loc}.{comb}");
                    return match comb {
                        "not" => Ok(Condition::Not(Box::new(compile_at(
                            child,
                            &here,
                            depth + 1,
                            leaves,
                        )?))),
                        _ => {
                            let Some(items) = child.as_array() else {
                                return Err(LoadIssue::new(
                                    here,
                                    format!("`{comb}` takes a list of conditions"),
                                ));
                            };
                            if items.is_empty() {
                                return Err(LoadIssue::new(
                                    here,
                                    format!("`{comb}` needs at least one condition"),
                                ));
                            }
                            let mut out = Vec::with_capacity(items.len());
                            for (i, c) in items.iter().enumerate() {
                                out.push(compile_at(
                                    c,
                                    &format!("{here}[{i}]"),
                                    depth + 1,
                                    leaves,
                                )?);
                            }
                            Ok(if comb == "all" {
                                Condition::All(out)
                            } else {
                                Condition::Any(out)
                            })
                        }
                    };
                }
            }
            compile_leaf(map, loc, leaves).map(|l| Condition::Leaf(Box::new(l)))
        }
        other => Err(LoadIssue::new(
            loc,
            format!(
                "a condition is a map ({{field, <operator>}}, all, any or not) or a boolean; found {}",
                kind_of(other)
            ),
        )),
    }
}

fn compile_leaf(
    map: &serde_json::Map<String, Value>,
    loc: &str,
    leaves: &mut usize,
) -> Result<Leaf, LoadIssue> {
    *leaves += 1;
    if *leaves > MAX_LEAVES {
        return Err(LoadIssue::new(
            loc,
            format!("condition has more than {MAX_LEAVES} field tests"),
        ));
    }
    let Some(field) = map.get("field") else {
        let keys: Vec<&str> = map.keys().map(String::as_str).collect();
        return Err(LoadIssue::new(
            loc,
            format!(
                "unknown condition {keys:?}: expected `all`, `any`, `not`, or a field test \
                 {{field: <path>, <operator>: <operand>}} with operator one of {OPERATORS}"
            ),
        ));
    };
    let Some(field) = field.as_str() else {
        return Err(LoadIssue::new(
            format!("{loc}.field"),
            "`field` must be a string path such as rshoney.decoy.id",
        ));
    };
    let path = FieldPath::parse(field).map_err(|m| LoadIssue::new(format!("{loc}.field"), m))?;
    let ci = match map.get("ci") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(LoadIssue::new(
                format!("{loc}.ci"),
                "`ci` must be true or false",
            ));
        }
    };
    let ops: Vec<(&String, &Value)> = map
        .iter()
        .filter(|(k, _)| k.as_str() != "field" && k.as_str() != "ci")
        .collect();
    let (name, operand) = match ops.as_slice() {
        [one] => *one,
        [] => {
            return Err(LoadIssue::new(
                loc,
                format!("field test on {field:?} has no operator; use one of {OPERATORS}"),
            ));
        }
        many => {
            let names: Vec<&str> = many.iter().map(|(k, _)| k.as_str()).collect();
            return Err(LoadIssue::new(
                loc,
                format!(
                    "field test on {field:?} has several operators {names:?}; combine tests with `all`"
                ),
            ));
        }
    };
    let here = format!("{loc}.{name}");
    let op = match name.as_str() {
        "eq" => Op::Eq(scalar(operand, ci, &here)?),
        "ne" => Op::Ne(scalar(operand, ci, &here)?),
        "in" => Op::In(scalars(operand, ci, &here)?),
        "not_in" => Op::NotIn(scalars(operand, ci, &here)?),
        "cidr" => {
            let items = strings(operand, false, &here)?;
            let mut nets = Vec::with_capacity(items.len());
            for (i, s) in items.iter().enumerate() {
                nets.push(Cidr::parse(s).map_err(|m| LoadIssue::new(format!("{here}[{i}]"), m))?);
            }
            Op::Cidr(nets)
        }
        "prefix" => Op::Prefix(strings(operand, ci, &here)?),
        "suffix" => Op::Suffix(strings(operand, ci, &here)?),
        "contains" => Op::Contains(strings(operand, ci, &here)?),
        "regex" => {
            let Some(p) = operand.as_str() else {
                return Err(LoadIssue::new(here, "`regex` takes one pattern string"));
            };
            if p.len() > MAX_REGEX_LEN {
                return Err(LoadIssue::new(
                    here,
                    format!("pattern longer than {MAX_REGEX_LEN} bytes"),
                ));
            }
            let re = RegexBuilder::new(p)
                .case_insensitive(ci)
                .size_limit(REGEX_SIZE_LIMIT)
                .dfa_size_limit(REGEX_SIZE_LIMIT)
                .nest_limit(64)
                .build()
                .map_err(|e| LoadIssue::new(here.clone(), format!("invalid regex: {e}")))?;
            Op::Regex(Box::new(re))
        }
        "gt" => Op::Gt(number(operand, &here)?),
        "gte" => Op::Gte(number(operand, &here)?),
        "lt" => Op::Lt(number(operand, &here)?),
        "lte" => Op::Lte(number(operand, &here)?),
        "before" => Op::Before(instant(operand, &here)?),
        "after" => Op::After(instant(operand, &here)?),
        "older_than" => Op::OlderThan(duration(operand, &here)?),
        "newer_than" => Op::NewerThan(duration(operand, &here)?),
        "exists" => match operand {
            Value::Bool(b) => Op::Exists(*b),
            _ => return Err(LoadIssue::new(here, "`exists` takes true or false")),
        },
        other => {
            return Err(LoadIssue::new(
                here,
                format!("unknown operator {other:?}; expected one of {OPERATORS} (or `ci`)"),
            ));
        }
    };
    if ci
        && !matches!(
            op,
            Op::Eq(_)
                | Op::Ne(_)
                | Op::In(_)
                | Op::NotIn(_)
                | Op::Prefix(_)
                | Op::Suffix(_)
                | Op::Contains(_)
                | Op::Regex(_)
        )
    {
        return Err(LoadIssue::new(
            format!("{loc}.ci"),
            format!("`ci` does not apply to operator {name:?}"),
        ));
    }
    Ok(Leaf { path, op, ci })
}

fn kind_of(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "a list",
        Value::Object(_) => "a map",
    }
}

fn scalar(v: &Value, ci: bool, loc: &str) -> Result<Scalar, LoadIssue> {
    match v {
        Value::String(s) => Ok(Scalar::Str(if ci { s.to_lowercase() } else { s.clone() })),
        Value::Number(n) => Ok(Scalar::Num(n.clone())),
        Value::Bool(b) => Ok(Scalar::Bool(*b)),
        Value::Null => Err(LoadIssue::new(
            loc,
            "null is not a comparable value; test absence with `exists: false`",
        )),
        other => Err(LoadIssue::new(
            loc,
            format!(
                "expected a string, number or boolean; found {}",
                kind_of(other)
            ),
        )),
    }
}

fn scalars(v: &Value, ci: bool, loc: &str) -> Result<Vec<Scalar>, LoadIssue> {
    let Some(items) = v.as_array() else {
        return Err(LoadIssue::new(loc, "expected a list of values"));
    };
    if items.is_empty() {
        return Err(LoadIssue::new(loc, "the list is empty"));
    }
    if items.len() > MAX_LIST {
        return Err(LoadIssue::new(loc, format!("more than {MAX_LIST} values")));
    }
    items
        .iter()
        .enumerate()
        .map(|(i, x)| scalar(x, ci, &format!("{loc}[{i}]")))
        .collect()
}

fn strings(v: &Value, ci: bool, loc: &str) -> Result<Vec<String>, LoadIssue> {
    let items: Vec<&Value> = match v {
        Value::String(_) => vec![v],
        Value::Array(a) => a.iter().collect(),
        other => {
            return Err(LoadIssue::new(
                loc,
                format!(
                    "expected a string or a list of strings; found {}",
                    kind_of(other)
                ),
            ));
        }
    };
    if items.is_empty() {
        return Err(LoadIssue::new(loc, "the list is empty"));
    }
    if items.len() > MAX_LIST {
        return Err(LoadIssue::new(loc, format!("more than {MAX_LIST} values")));
    }
    let mut out = Vec::with_capacity(items.len());
    for (i, x) in items.iter().enumerate() {
        match x.as_str() {
            Some(s) => out.push(if ci { s.to_lowercase() } else { s.to_owned() }),
            None => {
                return Err(LoadIssue::new(
                    format!("{loc}[{i}]"),
                    format!("expected a string; found {}", kind_of(x)),
                ));
            }
        }
    }
    Ok(out)
}

fn number(v: &Value, loc: &str) -> Result<f64, LoadIssue> {
    v.as_f64()
        .filter(|f| f.is_finite())
        .ok_or_else(|| LoadIssue::new(loc, format!("expected a number; found {}", kind_of(v))))
}

fn instant(v: &Value, loc: &str) -> Result<Timestamp, LoadIssue> {
    v.as_str()
        .and_then(Timestamp::parse_rfc3339)
        .ok_or_else(|| {
            LoadIssue::new(
                loc,
                "expected an RFC 3339 timestamp such as 2026-01-01T00:00:00Z",
            )
        })
}

fn duration(v: &Value, loc: &str) -> Result<Millis, LoadIssue> {
    match v.as_str() {
        Some(s) => parse_duration(s).map_err(|m| LoadIssue::new(loc, m)),
        None => Err(LoadIssue::new(loc, "expected a duration such as 10m or 1d")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn c(v: Value) -> Condition {
        Condition::compile(&v, "t").unwrap()
    }
    fn ev(cond: &Condition, doc: Value) -> bool {
        cond.eval(&doc, &EvalCtx::default())
    }

    #[test]
    fn cidr_parse_and_contains() {
        let n = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(n.contains("10.2.3.4".parse().unwrap()));
        assert!(n.contains("::ffff:10.2.3.4".parse().unwrap()));
        assert!(!n.contains("11.0.0.1".parse().unwrap()));
        let all = Cidr::parse("0.0.0.0/0").unwrap();
        assert!(all.contains("1.2.3.4".parse().unwrap()));
        let v6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8::1".parse().unwrap()));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("nope/8").is_err());
        assert!(
            Cidr::parse("192.0.2.1")
                .unwrap()
                .contains("192.0.2.1".parse().unwrap())
        );
    }

    #[test]
    fn each_operator() {
        let d = json!({
            "s": "Hello World", "n": 42, "f": 0.5, "b": true,
            "ip": "192.168.1.7", "arr": ["x", "y"],
            "t": "2026-06-01T00:00:00Z", "@timestamp": "2026-06-02T00:00:00Z"
        });
        assert!(ev(
            &c(json!({"field": "s", "eq": "Hello World"})),
            d.clone()
        ));
        assert!(ev(
            &c(json!({"field": "s", "eq": "hello world", "ci": true})),
            d.clone()
        ));
        assert!(!ev(
            &c(json!({"field": "s", "eq": "hello world"})),
            d.clone()
        ));
        assert!(ev(&c(json!({"field": "n", "eq": 42})), d.clone()));
        assert!(ev(&c(json!({"field": "n", "eq": 42.0})), d.clone()));
        assert!(!ev(&c(json!({"field": "n", "eq": "42"})), d.clone()));
        assert!(ev(&c(json!({"field": "b", "eq": true})), d.clone()));
        assert!(ev(&c(json!({"field": "s", "ne": "x"})), d.clone()));
        assert!(ev(&c(json!({"field": "missing", "ne": "x"})), d.clone()));
        assert!(!ev(&c(json!({"field": "arr", "ne": "x"})), d.clone()));
        assert!(ev(&c(json!({"field": "arr", "in": ["z", "y"]})), d.clone()));
        assert!(ev(&c(json!({"field": "arr", "not_in": ["z"]})), d.clone()));
        assert!(!ev(&c(json!({"field": "arr", "not_in": ["x"]})), d.clone()));
        assert!(ev(
            &c(json!({"field": "ip", "cidr": ["10.0.0.0/8", "192.168.0.0/16"]})),
            d.clone()
        ));
        assert!(!ev(
            &c(json!({"field": "s", "cidr": "10.0.0.0/8"})),
            d.clone()
        ));
        assert!(ev(&c(json!({"field": "s", "prefix": "Hell"})), d.clone()));
        assert!(ev(
            &c(json!({"field": "s", "suffix": ["xx", "World"]})),
            d.clone()
        ));
        assert!(ev(
            &c(json!({"field": "s", "contains": "o w", "ci": true})),
            d.clone()
        ));
        assert!(ev(&c(json!({"field": "s", "regex": "^H.*d$"})), d.clone()));
        assert!(ev(
            &c(json!({"field": "s", "regex": "world", "ci": true})),
            d.clone()
        ));
        assert!(ev(&c(json!({"field": "n", "gt": 41})), d.clone()));
        assert!(!ev(&c(json!({"field": "n", "gt": 42})), d.clone()));
        assert!(ev(&c(json!({"field": "n", "gte": 42})), d.clone()));
        assert!(ev(&c(json!({"field": "f", "lt": 1})), d.clone()));
        assert!(ev(&c(json!({"field": "f", "lte": 0.5})), d.clone()));
        assert!(!ev(&c(json!({"field": "s", "lte": 0.5})), d.clone()));
        assert!(ev(
            &c(json!({"field": "t", "before": "2026-07-01T00:00:00Z"})),
            d.clone()
        ));
        assert!(ev(
            &c(json!({"field": "t", "after": "2026-05-01T00:00:00Z"})),
            d.clone()
        ));
        let ctx = EvalCtx {
            event_time: Timestamp::parse_rfc3339("2026-06-02T00:00:00Z").unwrap(),
            ..EvalCtx::default()
        };
        assert!(c(json!({"field": "t", "older_than": "1d"})).eval(&d, &ctx));
        assert!(!c(json!({"field": "t", "older_than": "2d"})).eval(&d, &ctx));
        assert!(c(json!({"field": "t", "newer_than": "2d"})).eval(&d, &ctx));
        assert!(ev(&c(json!({"field": "s", "exists": true})), d.clone()));
        assert!(ev(&c(json!({"field": "zz", "exists": false})), d.clone()));
    }

    #[test]
    fn combinators() {
        let d = json!({"a": 1, "b": 2});
        assert!(ev(
            &c(json!({"all": [{"field": "a", "eq": 1}, {"field": "b", "eq": 2}]})),
            d.clone()
        ));
        assert!(!ev(
            &c(json!({"all": [{"field": "a", "eq": 1}, {"field": "b", "eq": 3}]})),
            d.clone()
        ));
        assert!(ev(
            &c(json!({"any": [{"field": "a", "eq": 9}, {"field": "b", "eq": 2}]})),
            d.clone()
        ));
        assert!(ev(&c(json!({"not": {"field": "a", "eq": 9}})), d.clone()));
        assert!(ev(&c(json!(true)), d.clone()));
        assert_eq!(
            c(json!({"all": [{"field": "a", "eq": 1}, {"not": {"field": "b", "eq": 2}}, {"field": "a", "gt": 0}]})).fields(),
            vec!["a".to_owned(), "b".to_owned()]
        );
    }

    #[test]
    fn precise_errors() {
        let e =
            Condition::compile(&json!({"field": "a", "equals": 1}), "rules[0].when").unwrap_err();
        assert_eq!(e.location, "rules[0].when.equals");
        assert!(e.message.contains("unknown operator"));
        let e = Condition::compile(
            &json!({"all": [{"field": "a", "eq": 1}, {"fild": "b"}]}),
            "w",
        )
        .unwrap_err();
        assert_eq!(e.location, "w.all[1]");
        let e = Condition::compile(&json!({"field": "a", "eq": 1, "ne": 2}), "w").unwrap_err();
        assert!(e.message.contains("several operators"));
        let e = Condition::compile(&json!({"field": "a", "cidr": ["10.0.0.0/8", "bad"]}), "w")
            .unwrap_err();
        assert_eq!(e.location, "w.cidr[1]");
        let e = Condition::compile(&json!({"field": "a", "regex": "(unclosed"}), "w").unwrap_err();
        assert!(e.message.contains("invalid regex"));
        let e = Condition::compile(&json!({"field": "a", "gt": 1, "ci": true}), "w").unwrap_err();
        assert_eq!(e.location, "w.ci");
        assert!(Condition::compile(&json!({"all": []}), "w").is_err());
        assert!(Condition::compile(&json!({"all": [true], "x": 1}), "w").is_err());
        assert!(Condition::compile(&json!({"field": "a", "eq": null}), "w").is_err());
        assert!(Condition::compile(&json!("a == 1"), "w").is_err());
        let mut deep = json!(true);
        for _ in 0..40 {
            deep = json!({"not": deep});
        }
        assert!(
            Condition::compile(&deep, "w")
                .unwrap_err()
                .message
                .contains("deeper")
        );
    }

    #[test]
    fn regex_cannot_blow_up() {
        let re = c(json!({"field": "s", "regex": "(a+)+$"}));
        let s = format!("{}!", "a".repeat(50_000));
        // Linear-time engine: completes quickly even on the classic catastrophic pattern.
        assert!(!ev(&re, json!({"s": s})));
    }
}
