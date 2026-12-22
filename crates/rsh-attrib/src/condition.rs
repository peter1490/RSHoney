//! Conditions over observation fields: the rule-file shape, validation, compilation and
//! evaluation.
//!
//! Structural validation runs while the YAML is deserialised, so its errors carry line,
//! column and path. Limits that depend on configuration (literal length, regex size…) are
//! checked at compilation and carry the rule identifier and path.

use std::collections::HashMap;
use std::fmt;

use memchr::memmem;
use regex::bytes::{Regex, RegexBuilder};
use regex_syntax::hir::literal::{ExtractKind, Extractor};
use regex_syntax::hir::{Class, Hir, HirKind};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer};

use crate::field::{Field, Parsed};
use crate::limits::Limits;
use crate::observation::Observation;
use crate::transform::{Transform, Val, apply_chain, lowercase};

/// A validated condition, as written in a rule file. Compiled into a matcher by the
/// [`crate::Attributor`].
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "RawCondition")]
pub struct Condition {
    pub(crate) node: CondNode,
}

#[derive(Clone, Debug)]
pub(crate) enum CondNode {
    All(Vec<CondNode>),
    Any(Vec<CondNode>),
    Not(Box<CondNode>),
    AtLeast(usize, Vec<CondNode>),
    Leaf(LeafSpec),
}

#[derive(Clone, Debug)]
pub(crate) struct LeafSpec {
    pub field: Field,
    pub transforms: Vec<Transform>,
    pub op: OpSpec,
}

#[derive(Clone, Debug)]
pub(crate) enum OpSpec {
    Equals(Vec<u8>),
    Prefix(Vec<u8>),
    Suffix(Vec<u8>),
    Contains(Vec<u8>),
    In(Vec<Vec<u8>>),
    Regex(String),
    Bytes {
        pattern: Vec<Option<u8>>,
        anchored: bool,
    },
    Num(NumRange),
    Exists(bool),
}

/// Numeric bounds; all present bounds must hold.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct NumRange {
    pub gt: Option<f64>,
    pub ge: Option<f64>,
    pub lt: Option<f64>,
    pub le: Option<f64>,
    pub eq: Option<f64>,
}

impl NumRange {
    fn is_empty(&self) -> bool {
        self.gt.is_none()
            && self.ge.is_none()
            && self.lt.is_none()
            && self.le.is_none()
            && self.eq.is_none()
    }

    fn holds(&self, v: f64) -> bool {
        self.gt.is_none_or(|b| v > b)
            && self.ge.is_none_or(|b| v >= b)
            && self.lt.is_none_or(|b| v < b)
            && self.le.is_none_or(|b| v <= b)
            && self.eq.is_none_or(|b| v == b)
    }
}

/// A literal in a rule file: a string, or a number or boolean written without quotes.
#[derive(Clone, Debug)]
struct Lit(String);

impl<'de> Deserialize<'de> for Lit {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Lit;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Lit, E> {
                Ok(Lit(v.to_owned()))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Lit, E> {
                Ok(Lit(v.to_string()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Lit, E> {
                Ok(Lit(v.to_string()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Lit, E> {
                Ok(Lit(v.to_string()))
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Lit, E> {
                Ok(Lit(v.to_string()))
            }
        }
        d.deserialize_any(V)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawAtLeast {
    n: usize,
    of: Vec<RawCondition>,
}

/// A condition as written, before validation (types and key names only).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawCondition {
    #[serde(default)]
    all: Option<Vec<RawCondition>>,
    #[serde(default)]
    any: Option<Vec<RawCondition>>,
    #[serde(default)]
    not: Option<Box<RawCondition>>,
    #[serde(default)]
    at_least: Option<RawAtLeast>,
    #[serde(default)]
    field: Option<String>,
    #[serde(default)]
    transforms: Option<Vec<Transform>>,
    #[serde(default)]
    case_insensitive: Option<bool>,
    #[serde(default)]
    equals: Option<Lit>,
    #[serde(default)]
    prefix: Option<Lit>,
    #[serde(default)]
    suffix: Option<Lit>,
    #[serde(default)]
    contains: Option<Lit>,
    #[serde(default, rename = "in")]
    in_list: Option<Vec<Lit>>,
    #[serde(default)]
    regex: Option<String>,
    #[serde(default)]
    bytes: Option<String>,
    #[serde(default)]
    bytes_prefix: Option<String>,
    #[serde(default)]
    gt: Option<f64>,
    #[serde(default)]
    ge: Option<f64>,
    #[serde(default)]
    lt: Option<f64>,
    #[serde(default)]
    le: Option<f64>,
    #[serde(default)]
    eq: Option<f64>,
    #[serde(default)]
    exists: Option<bool>,
}

const COMBINATORS: &str = "`all`, `any`, `not`, `at_least` or `field`";
const OPERATORS: &str =
    "equals, prefix, suffix, contains, in, regex, bytes, bytes_prefix, gt/ge/lt/le/eq, exists";

impl TryFrom<RawCondition> for Condition {
    type Error = String;

    fn try_from(r: RawCondition) -> Result<Self, String> {
        Condition::from_raw(r, "")
    }
}

/// Prefixes a message with the path of the element it concerns.
pub(crate) fn at(path: &str, msg: impl Into<String>) -> String {
    let msg = msg.into();
    if path.is_empty() {
        msg
    } else {
        format!("{path}: {msg}")
    }
}

fn sub(path: &str, part: &str) -> String {
    if path.is_empty() {
        part.to_owned()
    } else {
        format!("{path}.{part}")
    }
}

impl Condition {
    /// Validates a raw condition. Errors are `"<path>: <message>"`, the path relative to
    /// the caller-supplied `path` (`when.all[1].any[0]`).
    pub(crate) fn from_raw(r: RawCondition, path: &str) -> Result<Self, String> {
        Ok(Condition {
            node: node_from_raw(r, path)?,
        })
    }
}

fn node_from_raw(r: RawCondition, path: &str) -> Result<CondNode, String> {
    let mut kinds = Vec::new();
    if r.all.is_some() {
        kinds.push("all");
    }
    if r.any.is_some() {
        kinds.push("any");
    }
    if r.not.is_some() {
        kinds.push("not");
    }
    if r.at_least.is_some() {
        kinds.push("at_least");
    }
    if r.field.is_some() {
        kinds.push("field");
    }
    match kinds.len() {
        0 => {
            return Err(at(
                path,
                format!("empty condition: expected one of {COMBINATORS}"),
            ));
        }
        1 => {}
        _ => {
            return Err(at(
                path,
                format!(
                    "a condition takes exactly one of {COMBINATORS}; found {}",
                    kinds
                        .iter()
                        .map(|k| format!("`{k}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        }
    }
    let leaf_keys = leaf_keys_present(&r);
    if r.field.is_none()
        && let Some(k) = leaf_keys.first()
    {
        return Err(at(
            path,
            format!(
                "`{k}` only applies to a `field` condition, not to `{}`",
                kinds.first().copied().unwrap_or("")
            ),
        ));
    }
    let children = |v: Vec<RawCondition>, kind: &str| -> Result<Vec<CondNode>, String> {
        v.into_iter()
            .enumerate()
            .map(|(i, c)| node_from_raw(c, &sub(path, &format!("{kind}[{i}]"))))
            .collect()
    };
    Ok(if let Some(all) = r.all {
        if all.is_empty() {
            return Err(at(path, "`all` needs at least one condition"));
        }
        CondNode::All(children(all, "all")?)
    } else if let Some(any) = r.any {
        if any.is_empty() {
            return Err(at(path, "`any` needs at least one condition"));
        }
        CondNode::Any(children(any, "any")?)
    } else if let Some(not) = r.not {
        CondNode::Not(Box::new(node_from_raw(*not, &sub(path, "not"))?))
    } else if let Some(al) = r.at_least {
        if al.n == 0 || al.n > al.of.len() {
            return Err(at(
                path,
                format!(
                    "`at_least.n` must be between 1 and the number of conditions ({}), got {}",
                    al.of.len(),
                    al.n
                ),
            ));
        }
        CondNode::AtLeast(al.n, children(al.of, "at_least.of")?)
    } else {
        let field_name = r.field.clone().unwrap_or_default();
        CondNode::Leaf(leaf_from_raw(r, &field_name).map_err(|m| at(path, m))?)
    })
}

fn leaf_keys_present(r: &RawCondition) -> Vec<&'static str> {
    let mut v = Vec::new();
    let checks: [(&'static str, bool); 15] = [
        ("transforms", r.transforms.is_some()),
        ("case_insensitive", r.case_insensitive.is_some()),
        ("equals", r.equals.is_some()),
        ("prefix", r.prefix.is_some()),
        ("suffix", r.suffix.is_some()),
        ("contains", r.contains.is_some()),
        ("in", r.in_list.is_some()),
        ("regex", r.regex.is_some()),
        ("bytes", r.bytes.is_some()),
        ("bytes_prefix", r.bytes_prefix.is_some()),
        ("gt", r.gt.is_some()),
        ("ge", r.ge.is_some()),
        ("lt", r.lt.is_some()),
        ("le", r.le.is_some()),
        ("eq", r.eq.is_some()),
    ];
    for (k, present) in checks {
        if present {
            v.push(k);
        }
    }
    if r.exists.is_some() {
        v.push("exists");
    }
    v
}

fn leaf_from_raw(r: RawCondition, field_name: &str) -> Result<LeafSpec, String> {
    let field = Field::parse(field_name)?;
    let num = NumRange {
        gt: r.gt,
        ge: r.ge,
        lt: r.lt,
        le: r.le,
        eq: r.eq,
    };
    let mut ops: Vec<&'static str> = Vec::new();
    for (name, present) in [
        ("equals", r.equals.is_some()),
        ("prefix", r.prefix.is_some()),
        ("suffix", r.suffix.is_some()),
        ("contains", r.contains.is_some()),
        ("in", r.in_list.is_some()),
        ("regex", r.regex.is_some()),
        ("bytes", r.bytes.is_some()),
        ("bytes_prefix", r.bytes_prefix.is_some()),
        ("exists", r.exists.is_some()),
    ] {
        if present {
            ops.push(name);
        }
    }
    if !num.is_empty() {
        ops.push("gt/ge/lt/le/eq");
    }
    match ops.len() {
        0 => {
            return Err(format!(
                "field condition on `{field_name}` needs an operator, one of: {OPERATORS}"
            ));
        }
        1 => {}
        _ => {
            return Err(format!(
                "field condition on `{field_name}` has several operators ({}); use one per \
                 condition and combine conditions with `all` or `any`",
                ops.iter()
                    .map(|k| format!("`{k}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    let ci = r.case_insensitive.unwrap_or(false);
    let mut transforms = r.transforms.unwrap_or_default();
    let fold = |s: &str| -> Vec<u8> {
        if ci {
            lowercase(s.as_bytes(), usize::MAX)
        } else {
            s.as_bytes().to_vec()
        }
    };
    let nonempty = |name: &str, s: &str| -> Result<(), String> {
        if s.is_empty() {
            Err(format!("`{name}` needs a non-empty value"))
        } else {
            Ok(())
        }
    };
    let op_name = ops.first().copied().unwrap_or("");
    let ci_not_allowed = |what: &str| -> Result<(), String> {
        if ci {
            Err(format!("`case_insensitive` does not apply to `{what}`"))
        } else {
            Ok(())
        }
    };
    let op = if let Some(Lit(s)) = r.equals {
        nonempty("equals", &s)?;
        OpSpec::Equals(fold(&s))
    } else if let Some(Lit(s)) = r.prefix {
        nonempty("prefix", &s)?;
        OpSpec::Prefix(fold(&s))
    } else if let Some(Lit(s)) = r.suffix {
        nonempty("suffix", &s)?;
        OpSpec::Suffix(fold(&s))
    } else if let Some(Lit(s)) = r.contains {
        nonempty("contains", &s)?;
        OpSpec::Contains(fold(&s))
    } else if let Some(list) = r.in_list {
        if list.is_empty() {
            return Err("`in` needs at least one value".into());
        }
        let mut items = Vec::with_capacity(list.len());
        for (i, Lit(s)) in list.into_iter().enumerate() {
            if s.is_empty() {
                return Err(format!("`in[{i}]` is empty"));
            }
            items.push(fold(&s));
        }
        items.sort();
        items.dedup();
        OpSpec::In(items)
    } else if let Some(p) = r.regex {
        if p.is_empty() {
            return Err("`regex` needs a non-empty pattern".into());
        }
        let p = if ci { format!("(?i){p}") } else { p };
        regex_syntax::ParserBuilder::new()
            .utf8(false)
            .nest_limit(64)
            .build()
            .parse(&p)
            .map_err(|e| format!("invalid regex: {}", one_line(&e.to_string())))?;
        OpSpec::Regex(p)
    } else if let Some(p) = r.bytes {
        ci_not_allowed(op_name)?;
        OpSpec::Bytes {
            pattern: parse_byte_pattern(&p)?,
            anchored: false,
        }
    } else if let Some(p) = r.bytes_prefix {
        ci_not_allowed(op_name)?;
        OpSpec::Bytes {
            pattern: parse_byte_pattern(&p)?,
            anchored: true,
        }
    } else if let Some(e) = r.exists {
        ci_not_allowed("exists")?;
        OpSpec::Exists(e)
    } else {
        ci_not_allowed("numeric comparisons")?;
        for v in [num.gt, num.ge, num.lt, num.le, num.eq]
            .into_iter()
            .flatten()
        {
            if !v.is_finite() {
                return Err("numeric bounds must be finite numbers".into());
            }
        }
        OpSpec::Num(num)
    };
    if ci && !matches!(op, OpSpec::Regex(_)) && transforms.last() != Some(&Transform::Lowercase) {
        transforms.push(Transform::Lowercase);
    }
    Ok(LeafSpec {
        field,
        transforms,
        op,
    })
}

fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Parses `"4d 5a ?? 90"`: hex byte pairs, `??` wildcards, white space ignored.
fn parse_byte_pattern(s: &str) -> Result<Vec<Option<u8>>, String> {
    let compact: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if compact.is_empty() {
        return Err("byte pattern is empty".into());
    }
    if !compact.len().is_multiple_of(2) {
        return Err(format!(
            "byte pattern `{s}` has an odd number of digits; write bytes as two hex digits or `??`"
        ));
    }
    let mut out = Vec::with_capacity(compact.len() / 2);
    for (i, pair) in compact.chunks(2).enumerate() {
        match pair {
            [b'?', b'?'] => out.push(None),
            [h, l] if h.is_ascii_hexdigit() && l.is_ascii_hexdigit() => {
                let v = |c: u8| -> u8 {
                    match c {
                        b'0'..=b'9' => c - b'0',
                        b'a'..=b'f' => c - b'a' + 10,
                        _ => c.wrapping_sub(b'A').wrapping_add(10),
                    }
                };
                out.push(Some((v(*h) << 4) | v(*l)));
            }
            _ => {
                return Err(format!(
                    "byte pattern `{s}`: byte {i} is `{}`, expected two hex digits or `??`",
                    String::from_utf8_lossy(pair)
                ));
            }
        }
    }
    if out.iter().all(Option::is_none) {
        return Err("byte pattern needs at least one fixed byte".into());
    }
    Ok(out)
}

impl CondNode {
    pub(crate) fn depth(&self) -> usize {
        match self {
            CondNode::Leaf(_) => 1,
            CondNode::Not(c) => 1 + c.depth(),
            CondNode::All(v) | CondNode::Any(v) | CondNode::AtLeast(_, v) => {
                1 + v.iter().map(CondNode::depth).max().unwrap_or(0)
            }
        }
    }

    pub(crate) fn size(&self) -> usize {
        match self {
            CondNode::Leaf(_) => 1,
            CondNode::Not(c) => 1 + c.size(),
            CondNode::All(v) | CondNode::Any(v) | CondNode::AtLeast(_, v) => v
                .iter()
                .map(CondNode::size)
                .fold(1usize, usize::saturating_add),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Compilation
// ---------------------------------------------------------------------------------------------

/// A field plus a transform chain: the unit of value caching and prefiltering.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ViewKey {
    pub field: Field,
    pub transforms: Vec<Transform>,
}

/// Interns views so that rules sharing a field and transform chain share work.
#[derive(Default)]
pub(crate) struct ViewInterner {
    pub views: Vec<ViewKey>,
    index: HashMap<ViewKey, u32>,
}

impl ViewInterner {
    pub(crate) fn intern(&mut self, key: ViewKey) -> u32 {
        if let Some(id) = self.index.get(&key) {
            return *id;
        }
        let id = u32::try_from(self.views.len()).unwrap_or(u32::MAX);
        self.views.push(key.clone());
        self.index.insert(key, id);
        id
    }
}

#[derive(Debug)]
pub(crate) enum CNode {
    All(Vec<CNode>),
    Any(Vec<CNode>),
    Not(Box<CNode>),
    AtLeast(usize, Vec<CNode>),
    Leaf(CLeaf),
}

#[derive(Debug)]
pub(crate) struct CLeaf {
    pub view: u32,
    pub op: COp,
}

#[derive(Debug)]
pub(crate) enum COp {
    Equals(Vec<u8>),
    Prefix(Vec<u8>),
    Suffix(Vec<u8>),
    // Boxed: the searcher is several hundred bytes on x86_64, far larger than the other variants.
    Contains(Box<memmem::Finder<'static>>),
    In(Vec<Vec<u8>>),
    Regex(Regex),
    Num(NumRange),
    Exists(bool),
}

/// Literals of which at least one must occur in the given view for a condition to hold.
pub(crate) type Anchors = Vec<(u32, Vec<u8>)>;

const MAX_ANCHORS: usize = 64;

/// Compiles a validated condition. Errors are `(path, message)`.
pub(crate) fn compile(
    node: &CondNode,
    views: &mut ViewInterner,
    limits: &Limits,
    path: &str,
) -> Result<(CNode, Option<Anchors>), (String, String)> {
    let child_path = |kind: &str, i: usize| -> String {
        if path.is_empty() {
            format!("{kind}[{i}]")
        } else {
            format!("{path}.{kind}[{i}]")
        }
    };
    match node {
        CondNode::All(children) | CondNode::Any(children) | CondNode::AtLeast(_, children) => {
            let kind = match node {
                CondNode::All(_) => "all",
                CondNode::Any(_) => "any",
                _ => "at_least.of",
            };
            let mut compiled = Vec::with_capacity(children.len());
            let mut anchors = Vec::with_capacity(children.len());
            for (i, c) in children.iter().enumerate() {
                let (cn, a) = compile(c, views, limits, &child_path(kind, i))?;
                compiled.push(cn);
                anchors.push(a);
            }
            Ok(match node {
                CondNode::All(_) => (CNode::All(compiled), best_anchor(anchors)),
                CondNode::Any(_) => (CNode::Any(compiled), union_anchor(anchors)),
                CondNode::AtLeast(n, _) => (CNode::AtLeast(*n, compiled), union_anchor(anchors)),
                _ => (CNode::Any(compiled), None),
            })
        }
        CondNode::Not(c) => {
            let p = if path.is_empty() {
                "not".to_owned()
            } else {
                format!("{path}.not")
            };
            let (cn, _) = compile(c, views, limits, &p)?;
            Ok((CNode::Not(Box::new(cn)), None))
        }
        CondNode::Leaf(leaf) => compile_leaf(leaf, views, limits, path),
    }
}

fn best_anchor(sets: Vec<Option<Anchors>>) -> Option<Anchors> {
    sets.into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
        .max_by_key(|s| {
            let min_len = s.iter().map(|(_, l)| l.len()).min().unwrap_or(0);
            (min_len.min(16), usize::MAX - s.len())
        })
}

fn union_anchor(sets: Vec<Option<Anchors>>) -> Option<Anchors> {
    let mut out = Vec::new();
    for s in sets {
        let s = s?;
        if s.is_empty() {
            return None;
        }
        out.extend(s);
        if out.len() > MAX_ANCHORS {
            return None;
        }
    }
    Some(out)
}

fn compile_leaf(
    leaf: &LeafSpec,
    views: &mut ViewInterner,
    limits: &Limits,
    path: &str,
) -> Result<(CNode, Option<Anchors>), (String, String)> {
    let err = |m: String| (path.to_owned(), m);
    let check_len = |what: &str, l: &[u8]| -> Result<(), (String, String)> {
        if l.len() > limits.max_literal_len {
            Err(err(format!(
                "`{what}` literal is {} bytes, the limit is {}",
                l.len(),
                limits.max_literal_len
            )))
        } else {
            Ok(())
        }
    };
    let view = views.intern(ViewKey {
        field: leaf.field.clone(),
        transforms: leaf.transforms.clone(),
    });
    let lit_anchor = |l: &[u8]| Some(vec![(view, l.to_vec())]);
    let (op, anchors) = match &leaf.op {
        OpSpec::Equals(l) => {
            check_len("equals", l)?;
            (COp::Equals(l.clone()), lit_anchor(l))
        }
        OpSpec::Prefix(l) => {
            check_len("prefix", l)?;
            (COp::Prefix(l.clone()), lit_anchor(l))
        }
        OpSpec::Suffix(l) => {
            check_len("suffix", l)?;
            (COp::Suffix(l.clone()), lit_anchor(l))
        }
        OpSpec::Contains(l) => {
            check_len("contains", l)?;
            (
                COp::Contains(Box::new(memmem::Finder::new(l).into_owned())),
                lit_anchor(l),
            )
        }
        OpSpec::In(items) => {
            for l in items {
                check_len("in", l)?;
            }
            let a = (items.len() <= MAX_ANCHORS)
                .then(|| items.iter().map(|l| (view, l.clone())).collect());
            (COp::In(items.clone()), a)
        }
        OpSpec::Regex(p) => {
            if p.len() > limits.max_regex_len {
                return Err(err(format!(
                    "regex is {} bytes, the limit is {}",
                    p.len(),
                    limits.max_regex_len
                )));
            }
            let re = build_regex(p, limits).map_err(err)?;
            (COp::Regex(re), regex_anchors(p, view))
        }
        OpSpec::Bytes { pattern, anchored } => {
            if pattern.len() > limits.max_literal_len {
                return Err(err(format!(
                    "byte pattern is {} bytes, the limit is {}",
                    pattern.len(),
                    limits.max_literal_len
                )));
            }
            let mut src = String::from("(?s-u)");
            if *anchored {
                src.push_str("\\A");
            }
            for b in pattern {
                match b {
                    Some(b) => src.push_str(&format!("\\x{b:02x}")),
                    None => src.push('.'),
                }
            }
            let re = build_regex(&src, limits).map_err(err)?;
            let longest = pattern
                .split(Option::is_none)
                .max_by_key(|run| run.len())
                .map(|run| run.iter().flatten().copied().collect::<Vec<u8>>())
                .filter(|run| !run.is_empty());
            (COp::Regex(re), longest.map(|l| vec![(view, l)]))
        }
        OpSpec::Num(r) => (COp::Num(*r), None),
        OpSpec::Exists(e) => (COp::Exists(*e), None),
    };
    Ok((CNode::Leaf(CLeaf { view, op }), anchors))
}

fn build_regex(src: &str, limits: &Limits) -> Result<Regex, String> {
    RegexBuilder::new(src)
        .size_limit(limits.regex_size_limit)
        .dfa_size_limit(limits.regex_dfa_size_limit)
        .nest_limit(64)
        .build()
        .map_err(|e| format!("regex rejected: {}", one_line(&e.to_string())))
}

/// Literals of which every match of the regex contains one: its prefixes, or, when it has
/// none or only shorter ones, the best literal required inside it (`.*foo`,
/// `\d+ union \d+`).
fn regex_anchors(pattern: &str, view: u32) -> Option<Anchors> {
    let hir = regex_syntax::ParserBuilder::new()
        .utf8(false)
        .nest_limit(64)
        .build()
        .parse(pattern)
        .ok()?;
    let inner = required_literals(&hir)
        .filter(|set| set.iter().all(|l| l.len() >= MIN_INNER_LITERAL))
        .map(|set| set.into_iter().map(|l| (view, l)).collect::<Anchors>());
    let shortest = |a: &Anchors| a.iter().map(|(_, l)| l.len()).min().unwrap_or(0);
    match (prefix_anchors(&hir, view), inner) {
        (Some(prefix), Some(inner)) if shortest(&inner) > shortest(&prefix) => Some(inner),
        (prefix, inner) => prefix.or(inner),
    }
}

fn prefix_anchors(hir: &Hir, view: u32) -> Option<Anchors> {
    let mut ex = Extractor::new();
    ex.kind(ExtractKind::Prefix)
        .limit_class(8)
        .limit_repeat(8)
        .limit_literal_len(32)
        .limit_total(MAX_ANCHORS);
    let seq = ex.extract(hir);
    let lits = seq.literals()?;
    if lits.is_empty() || lits.len() > MAX_ANCHORS || lits.iter().any(|l| l.as_bytes().is_empty()) {
        return None;
    }
    Some(lits.iter().map(|l| (view, l.as_bytes().to_vec())).collect())
}

/// Shortest literal required inside a regex that is worth indexing.
const MIN_INNER_LITERAL: usize = 2;
/// Longest literal kept (a longer one selects no better).
const MAX_INNER_LITERAL: usize = 32;

/// The byte a node matches when it matches exactly one, ASCII case aside: a one-byte class or
/// a letter in both cases. `(?i)k` and `(?i)s` also match non-ASCII look-alikes, which the
/// prefilter would miss, so they give nothing.
fn single_byte(hir: &Hir) -> Option<u8> {
    let mut chars = Vec::with_capacity(2);
    match hir.kind() {
        HirKind::Class(Class::Unicode(class)) => {
            for range in class.ranges() {
                if u32::from(range.end()) - u32::from(range.start()) > 1 {
                    return None;
                }
                chars.extend([range.start(), range.end()]);
                chars.dedup();
                if chars.len() > 2 {
                    return None;
                }
            }
        }
        HirKind::Class(Class::Bytes(class)) => {
            for range in class.ranges() {
                if range.end().saturating_sub(range.start()) > 1 {
                    return None;
                }
                chars.extend([char::from(range.start()), char::from(range.end())]);
                chars.dedup();
                if chars.len() > 2 {
                    return None;
                }
            }
        }
        _ => return None,
    }
    let first = *chars.first()?;
    chars
        .iter()
        .all(|c| c.is_ascii() && c.eq_ignore_ascii_case(&first))
        .then(|| u8::try_from(first.to_ascii_lowercase()).ok())
        .flatten()
}

/// The bytes a node matches when it can only match one string (ASCII case aside).
fn exact(hir: &Hir) -> Option<Vec<u8>> {
    match hir.kind() {
        HirKind::Literal(literal) => Some(literal.0.to_vec()),
        HirKind::Class(_) => single_byte(hir).map(|b| vec![b]),
        HirKind::Capture(capture) => exact(&capture.sub),
        HirKind::Concat(parts) => {
            let mut out = Vec::new();
            for part in parts {
                out.extend(exact(part)?);
                if out.len() > MAX_INNER_LITERAL {
                    return None;
                }
            }
            Some(out)
        }
        _ => None,
    }
}

fn selectivity(set: &[Vec<u8>]) -> (usize, usize) {
    let shortest = set.iter().map(Vec::len).min().unwrap_or(0);
    (shortest.min(16), usize::MAX - set.len())
}

/// Strings of which every match of `hir` contains one (ASCII case aside). `None` when there
/// is no such small set.
fn required_literals(hir: &Hir) -> Option<Vec<Vec<u8>>> {
    match hir.kind() {
        HirKind::Literal(_) | HirKind::Class(_) => exact(hir).map(|l| vec![l]),
        HirKind::Capture(capture) => required_literals(&capture.sub),
        HirKind::Repetition(repetition) if repetition.min > 0 => required_literals(&repetition.sub),
        HirKind::Alternation(parts) => {
            let mut out = Vec::new();
            for part in parts {
                out.extend(required_literals(part)?);
                if out.len() > MAX_ANCHORS {
                    return None;
                }
            }
            (!out.is_empty()).then_some(out)
        }
        HirKind::Concat(parts) => {
            let mut sets: Vec<Vec<Vec<u8>>> = Vec::new();
            // Bytes that are adjacent in every match.
            let mut run: Vec<u8> = Vec::new();
            let end_run = |run: &mut Vec<u8>, sets: &mut Vec<Vec<Vec<u8>>>| {
                if !run.is_empty() {
                    run.truncate(MAX_INNER_LITERAL);
                    sets.push(vec![std::mem::take(run)]);
                }
            };
            for part in parts {
                if let Some(bytes) = exact(part) {
                    run.extend(bytes);
                    continue;
                }
                match part.kind() {
                    // Zero width: what is on both sides stays adjacent.
                    HirKind::Look(_) | HirKind::Empty => {}
                    // `x+`: one `x` ends the run before it, one starts the run after it.
                    HirKind::Repetition(r) if r.min > 0 && exact(&r.sub).is_some() => {
                        let once = exact(&r.sub).unwrap_or_default();
                        run.extend_from_slice(&once);
                        end_run(&mut run, &mut sets);
                        run = once;
                    }
                    _ => {
                        end_run(&mut run, &mut sets);
                        sets.extend(required_literals(part));
                    }
                }
            }
            end_run(&mut run, &mut sets);
            sets.into_iter().max_by_key(|set| selectivity(set))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------------------------

/// Per-observation evaluation context: lazily computed, cached view values.
pub(crate) struct EvalCtx<'o, 'c> {
    pub obs: &'o Observation,
    views: &'c [ViewKey],
    limits: &'c Limits,
    cache: Vec<Option<Vec<Val<'o>>>>,
    params: Option<Parsed>,
}

impl<'o, 'c> EvalCtx<'o, 'c> {
    /// `params` are the request parameters when the caller has read them already.
    pub(crate) fn new(
        obs: &'o Observation,
        views: &'c [ViewKey],
        limits: &'c Limits,
        params: Option<Parsed>,
    ) -> Self {
        Self {
            obs,
            views,
            limits,
            cache: (0..views.len()).map(|_| None).collect(),
            params,
        }
    }

    pub(crate) fn values(&mut self, id: u32) -> &[Val<'o>] {
        let idx = id as usize;
        let missing = matches!(self.cache.get(idx), Some(None));
        if missing && let Some(key) = self.views.get(idx) {
            let raw = key.field.extract(self.obs, self.limits, &mut self.params);
            let vals = apply_chain(raw, &key.transforms, self.limits);
            if let Some(slot) = self.cache.get_mut(idx) {
                *slot = Some(vals);
            }
        }
        self.cache
            .get(idx)
            .and_then(|c| c.as_deref())
            .unwrap_or(&[])
    }
}

impl CNode {
    pub(crate) fn eval(&self, ctx: &mut EvalCtx<'_, '_>) -> bool {
        match self {
            CNode::All(v) => v.iter().all(|c| c.eval(ctx)),
            CNode::Any(v) => v.iter().any(|c| c.eval(ctx)),
            CNode::Not(c) => !c.eval(ctx),
            CNode::AtLeast(n, v) => {
                let mut hits = 0usize;
                for c in v {
                    if c.eval(ctx) {
                        hits += 1;
                        if hits >= *n {
                            return true;
                        }
                    }
                }
                false
            }
            CNode::Leaf(leaf) => {
                let vals = ctx.values(leaf.view);
                leaf.op.matches(vals)
            }
        }
    }
}

impl COp {
    fn matches(&self, vals: &[Val<'_>]) -> bool {
        match self {
            COp::Exists(e) => vals.is_empty() != *e,
            COp::Num(r) => vals.iter().any(|v| v.num().is_some_and(|n| r.holds(n))),
            _ => vals.iter().any(|v| {
                let b = v.bytes();
                let b: &[u8] = b.as_ref();
                match self {
                    COp::Equals(l) => b == l.as_slice(),
                    COp::Prefix(l) => b.starts_with(l),
                    COp::Suffix(l) => b.ends_with(l),
                    COp::Contains(f) => f.find(b).is_some(),
                    COp::In(items) => items.binary_search_by(|i| i.as_slice().cmp(b)).is_ok(),
                    COp::Regex(re) => re.is_match(b),
                    COp::Num(_) | COp::Exists(_) => false,
                }
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(y: &str) -> Result<Condition, String> {
        serde_yaml_ng::from_str::<Condition>(y).map_err(|e| e.to_string())
    }

    #[test]
    fn structural_errors_are_precise() {
        let e = parse("{}").unwrap_err();
        assert!(e.contains("empty condition"), "{e}");
        let e = parse("{all: [], any: []}").unwrap_err();
        assert!(e.contains("exactly one of"), "{e}");
        let e = parse("{field: http.path, contains: a, regex: b}").unwrap_err();
        assert!(e.contains("several operators (`contains`, `regex`)"), "{e}");
        let e = parse("{field: http.path}").unwrap_err();
        assert!(e.contains("needs an operator"), "{e}");
        let e = parse("{all: [{field: http.path, contains: a}], contains: b}").unwrap_err();
        assert!(
            e.contains("`contains` only applies to a `field` condition"),
            "{e}"
        );
        let e = parse("{field: http.pth, contains: a}").unwrap_err();
        assert!(e.contains("unknown field `http.pth`"), "{e}");
        let e = parse("{field: http.path, regex: '(a'}").unwrap_err();
        assert!(e.contains("invalid regex"), "{e}");
        let e = parse("{field: payload, bytes: '4d 5'}").unwrap_err();
        assert!(e.contains("odd number of digits"), "{e}");
        let e = parse("{field: payload, bytes: '4d zz'}").unwrap_err();
        assert!(e.contains("byte 1 is `zz`"), "{e}");
        let e = parse("{field: payload, bytes: '?? ??'}").unwrap_err();
        assert!(e.contains("at least one fixed byte"), "{e}");
        let e = parse("{field: payload, bytes: '41', case_insensitive: true}").unwrap_err();
        assert!(
            e.contains("`case_insensitive` does not apply to `bytes`"),
            "{e}"
        );
        let e = parse("{field: http.path, contains: ''}").unwrap_err();
        assert!(e.contains("non-empty"), "{e}");
        let e = parse("{at_least: {n: 3, of: [{field: protocol, equals: a}]}}").unwrap_err();
        assert!(
            e.contains("between 1 and the number of conditions (1), got 3"),
            "{e}"
        );
        let e = parse("{field: http.path, contains: a, transforms: [rot13]}").unwrap_err();
        assert!(e.contains("unknown transform `rot13`"), "{e}");
        let e = parse("{field: http.path, contans: a}").unwrap_err();
        assert!(e.contains("unknown field `contans`"), "{e}");
        let e = parse("{field: http.path, in: []}").unwrap_err();
        assert!(e.contains("`in` needs at least one value"), "{e}");
    }

    #[test]
    fn errors_carry_location() {
        // Unknown keys: exact line and serde path.
        let e = serde_yaml_ng::from_str::<Vec<Condition>>(
            "- field: protocol\n  equals: http\n- all:\n  - field: http.path\n    regx: x\n",
        )
        .unwrap_err();
        assert_eq!(e.location().map(|l| l.line()), Some(5));
        assert!(
            e.to_string().contains("[1].all[0]: unknown field `regx`"),
            "{e}"
        );
        // Semantic errors: the message carries the path inside the condition.
        let e = parse(
            "{all: [{field: protocol, equals: x}, {any: [{field: http.path, regex: '(x'}]}]}",
        )
        .unwrap_err();
        assert!(e.contains("all[1].any[0]: invalid regex"), "{e}");
    }

    fn literals(pattern: &str) -> Option<Vec<String>> {
        regex_anchors(pattern, 0).map(|a| {
            a.into_iter()
                .map(|(_, l)| String::from_utf8_lossy(&l).into_owned())
                .collect()
        })
    }

    #[test]
    fn regexes_without_a_literal_prefix_are_indexed_by_what_they_contain() {
        let owned = |l: &[&str]| Some(l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        assert_eq!(literals(".*cmd\\.exe"), owned(&["cmd.exe"]));
        assert_eq!(literals("\\d+ union +select"), owned(&[" select"]));
        assert_eq!(literals("[0-9]+(jndi|ldap):"), owned(&["jndi", "ldap"]));
        assert_eq!(literals("\\w*(?:/etc/passwd)$"), owned(&["/etc/passwd"]));
        assert_eq!(literals(".{0,20}ab+cd"), owned(&["bcd"]));
        // Nothing every match must hold.
        for none in [
            ".*",
            "[a-z]+\\d*",
            "(abc)?\\d",
            ".*(foobar|\\d)",
            "\\d+x\\d+",
        ] {
            assert_eq!(literals(none), None, "{none}");
        }
        // In any case, but not the letters that have non-ASCII forms.
        assert_eq!(literals("(?i).*admin"), owned(&["admin"]));
        assert_eq!(literals("(?i)\\d+pass"), owned(&["pa"]));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4000))]

        /// Whatever a regex matches contains one of the literals it is indexed by.
        #[test]
        fn no_match_is_lost_to_the_index(
            pattern in pattern_strategy(),
            haystack in "[abkKsSxy/\u{212a}\u{17f} ]{0,14}",
        ) {
            let Ok(re) = build_regex(&pattern, &Limits::default()) else {
                return Ok(());
            };
            if !re.is_match(haystack.as_bytes()) {
                return Ok(());
            }
            if let Some(anchors) = regex_anchors(&pattern, 0) {
                let hay = haystack.as_bytes().to_ascii_lowercase();
                let found = anchors.iter().any(|(_, l)| {
                    memmem::find(&hay, &l.to_ascii_lowercase()).is_some()
                });
                proptest::prop_assert!(found, "{pattern:?} matches {haystack:?}: {anchors:?}");
            }
        }
    }

    /// Small regexes over a small alphabet, so that random text often matches them.
    fn pattern_strategy() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::prelude::*;
        let atom = prop_oneof![
            "[abksxy/]{1,3}",
            Just(".".to_owned()),
            Just("[ab]".to_owned()),
            Just("[kK]".to_owned()),
            Just(".*".to_owned()),
            Just("\\b".to_owned()),
            Just("^".to_owned()),
            Just("$".to_owned()),
        ];
        let node = atom.prop_recursive(3, 24, 4, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 1..4).prop_map(|v| v.concat()),
                proptest::collection::vec(inner.clone(), 1..3)
                    .prop_map(|v| format!("(?:{})", v.join("|"))),
                (
                    inner,
                    prop_oneof![Just("?"), Just("*"), Just("+"), Just("{2}"), Just("{0,2}")]
                )
                    .prop_map(|(p, q)| format!("(?:{p}){q}")),
            ]
        });
        (any::<bool>(), proptest::collection::vec(node, 1..4)).prop_map(|(ci, parts)| {
            let flag = if ci { "(?i)" } else { "" };
            format!("{flag}{}", parts.concat())
        })
    }

    #[test]
    fn case_insensitive_appends_lowercase() {
        let c = parse("{field: http.path, contains: ABC, case_insensitive: true}").unwrap();
        match c.node {
            CondNode::Leaf(l) => {
                assert_eq!(l.transforms, vec![Transform::Lowercase]);
                assert!(matches!(l.op, OpSpec::Contains(ref v) if v == b"abc"));
            }
            _ => panic!("leaf expected"),
        }
    }

    #[test]
    fn numbers_accepted_as_literals() {
        let c = parse("{field: conn.dst_port, equals: 443}").unwrap();
        assert!(
            matches!(c.node, CondNode::Leaf(LeafSpec { op: OpSpec::Equals(ref v), .. }) if v == b"443")
        );
    }

    #[test]
    fn regex_anchor_extraction() {
        let a = regex_anchors("foo(bar|baz)", 0).unwrap();
        let lits: Vec<&[u8]> = a.iter().map(|(_, l)| l.as_slice()).collect();
        assert_eq!(lits, vec![&b"foobar"[..], &b"foobaz"[..]]);
        // Case-insensitive patterns expand to case variants (or give up), never to nothing.
        assert!(regex_anchors("(?i)ab", 0).is_none_or(|a| a.len() >= 4));
        assert!(regex_anchors("abc.*def", 0).is_some());
        let inner = regex_anchors(".*abc", 0).unwrap();
        assert_eq!(inner, vec![(0, b"abc".to_vec())]);
        assert!(regex_anchors("a?", 0).is_none());
    }
}
