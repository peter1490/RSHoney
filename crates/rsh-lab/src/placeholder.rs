//! `send` templates: literal bytes (escapes decoded) interleaved with `{{placeholders}}`.

use std::collections::{BTreeMap, HashMap};

use rsh_base::Env;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::escape::{EscapeError, decode_escapes};

/// Longest random placeholder, in characters.
pub const MAX_RAND_LEN: usize = 4096;

/// Alphabet of a random placeholder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RandKind {
    /// `[A-Za-z0-9]`
    Alnum,
    /// `[0-9a-f]`
    Hex,
    /// `[0-9]`
    Digits,
}

impl RandKind {
    fn alphabet(self) -> &'static [u8] {
        match self {
            RandKind::Alnum => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            RandKind::Hex => b"0123456789abcdef",
            RandKind::Digits => b"0123456789",
        }
    }
}

/// One placeholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Placeholder {
    TargetHost,
    TargetAddr,
    TargetPort,
    ClientAddr,
    ClientPort,
    Rand {
        kind: RandKind,
        len: usize,
        /// `#name` suffix: same value for every occurrence in one probe run.
        name: Option<String>,
    },
    /// `{{fact.<dotted.path>}}` (format 2): a persona fact of the target; `<path>.<n>` picks
    /// element `n` of a list fact.
    Fact(String),
    /// `{{var.<name>}}` (format 2): bytes extracted from an earlier response of the same run
    /// (`recv.extract`).
    Var(String),
    /// `{{len:<region>}}`, `{{len.<encoding>:<region>}}` (format 2): the byte length of a
    /// region of this probe's sent bytes.
    Len {
        region: String,
        enc: LenEnc,
    },
    /// `{{begin:<region>}}` (format 2): start of a region (no bytes).
    Begin(String),
    /// `{{end:<region>}}` (format 2): end of a region (no bytes).
    End(String),
}

impl Placeholder {
    /// Lowest corpus format that has this placeholder.
    pub fn min_format(&self) -> u32 {
        match self {
            Placeholder::Fact(_)
            | Placeholder::Var(_)
            | Placeholder::Len { .. }
            | Placeholder::Begin(_)
            | Placeholder::End(_) => 2,
            _ => 1,
        }
    }
}

/// How a computed length is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LenEnc {
    /// Decimal digits (`len`).
    Dec,
    /// Lower-case hexadecimal digits (`len.hex`), as in chunk sizes.
    Hex,
    /// One byte (`len.u8`).
    U8,
    /// Two bytes, big / little endian (`len.u16be`, `len.u16le`).
    U16Be,
    U16Le,
    /// Three bytes, little endian (`len.u24le`).
    U24Le,
    /// Four bytes, big / little endian (`len.u32be`, `len.u32le`).
    U32Be,
    U32Le,
}

impl LenEnc {
    /// Width in bytes of the binary encodings (`None`: decimal and hex, whose width depends
    /// on the value).
    pub fn width(self) -> Option<usize> {
        match self {
            LenEnc::Dec | LenEnc::Hex => None,
            LenEnc::U8 => Some(1),
            LenEnc::U16Be | LenEnc::U16Le => Some(2),
            LenEnc::U24Le => Some(3),
            LenEnc::U32Be | LenEnc::U32Le => Some(4),
        }
    }

    /// The length written in this encoding; `None` when it does not fit.
    pub fn encode(self, n: usize) -> Option<Vec<u8>> {
        let v = u64::try_from(n).ok()?;
        let le = |w: usize| -> Option<Vec<u8>> {
            (w >= 8 || v >> (8 * w) == 0).then(|| v.to_le_bytes().get(..w).unwrap_or(&[]).to_vec())
        };
        Some(match self {
            LenEnc::Dec => n.to_string().into_bytes(),
            LenEnc::Hex => format!("{n:x}").into_bytes(),
            LenEnc::U8 | LenEnc::U16Le | LenEnc::U24Le | LenEnc::U32Le => le(self.width()?)?,
            LenEnc::U16Be | LenEnc::U32Be => {
                let mut b = le(self.width()?)?;
                b.reverse();
                b
            }
        })
    }
}

/// Values of format-2 placeholders during one probe run.
pub struct V2Ctx<'a> {
    /// Persona facts of the target (flattened dotted keys, list values).
    pub facts: &'a BTreeMap<String, Vec<String>>,
    /// Variables extracted so far in this run.
    pub vars: &'a HashMap<String, Vec<u8>>,
}

/// One piece of an expanded template, before computed lengths are resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Piece {
    /// Bytes to send; `Some(expr)` when they are a placeholder's value.
    Bytes(Vec<u8>, Option<String>),
    /// A computed length, resolved once its region is known.
    Len {
        expr: String,
        region: String,
        enc: LenEnc,
    },
    /// Region start or end.
    Begin(String),
    End(String),
}

impl Piece {
    /// Bytes this piece contributes to a region length (binary lengths count their width;
    /// decimal and hex lengths may not lie inside a region and count 0 here).
    fn len_in_region(&self) -> usize {
        match self {
            Piece::Bytes(b, _) => b.len(),
            Piece::Len { enc, .. } => enc.width().unwrap_or(0),
            Piece::Begin(_) | Piece::End(_) => 0,
        }
    }
}

/// A persona fact by dotted path: a single-valued fact, or element `<n>` of a list fact
/// (`<path>.<n>`).
pub fn fact_value(facts: &BTreeMap<String, Vec<String>>, path: &str) -> Result<String, String> {
    if let Some(v) = facts.get(path) {
        return match v.as_slice() {
            [one] => Ok(one.clone()),
            [] => Err(format!("fact {path} has no value")),
            _ => Err(format!(
                "fact {path} is a list of {}: use fact.{path}.<index>",
                v.len()
            )),
        };
    }
    if let Some((base, idx)) = path.rsplit_once('.')
        && let Ok(i) = idx.parse::<usize>()
        && let Some(v) = facts.get(base)
    {
        return v
            .get(i)
            .cloned()
            .ok_or_else(|| format!("fact {base} has no element {i}"));
    }
    Err(format!("the target has no persona fact {path}"))
}

/// Lengths of the regions that end within `steps` (pieces of the send steps of a run expanded
/// so far, in order): each region from its `begin` to its `end`. Errors on a region ended
/// before it began, begun twice, or holding a decimal or hex length.
pub fn region_lengths(steps: &[&[Piece]]) -> Result<HashMap<String, usize>, String> {
    let mut open: BTreeMap<String, usize> = BTreeMap::new();
    let mut done: HashMap<String, usize> = HashMap::new();
    for pieces in steps {
        for p in *pieces {
            match p {
                Piece::Begin(r) => {
                    if open.contains_key(r) || done.contains_key(r) {
                        return Err(format!("region {r} begins twice"));
                    }
                    open.insert(r.clone(), 0);
                }
                Piece::End(r) => match open.remove(r) {
                    Some(n) => {
                        done.insert(r.clone(), n);
                    }
                    None => return Err(format!("region {r} ends without a begin")),
                },
                other => {
                    if let Piece::Len { enc, expr, .. } = other
                        && enc.width().is_none()
                        && !open.is_empty()
                    {
                        return Err(format!(
                            "{{{{{expr}}}}} lies inside a region: only fixed-width (binary) lengths may"
                        ));
                    }
                    let add = other.len_in_region();
                    for n in open.values_mut() {
                        *n = n.saturating_add(add);
                    }
                }
            }
        }
    }
    // Regions still open end in steps not expanded yet: their lengths are not known (and not
    // needed: a length is expanded together with the steps that end its region).
    Ok(done)
}

/// Bytes and expansion records of one step's pieces, with region lengths known.
pub fn flatten(
    pieces: &[Piece],
    regions: &HashMap<String, usize>,
) -> Result<(Vec<u8>, Vec<Expansion>), String> {
    let mut out = Vec::new();
    let mut exps = Vec::new();
    for p in pieces {
        match p {
            Piece::Bytes(b, expr) => {
                if let Some(e) = expr {
                    exps.push(Expansion {
                        expr: e.clone(),
                        value: String::from_utf8_lossy(b).into_owned(),
                        off: out.len(),
                        len: b.len(),
                    });
                }
                out.extend_from_slice(b);
            }
            Piece::Len { expr, region, enc } => {
                let n = regions
                    .get(region)
                    .ok_or_else(|| format!("region {region} is not known yet"))?;
                let b = enc
                    .encode(*n)
                    .ok_or_else(|| format!("length {n} does not fit {{{{{expr}}}}}"))?;
                exps.push(Expansion {
                    expr: expr.clone(),
                    value: String::from_utf8_lossy(&b).into_owned(),
                    off: out.len(),
                    len: b.len(),
                });
                out.extend_from_slice(&b);
            }
            Piece::Begin(_) | Piece::End(_) => {}
        }
    }
    Ok((out, exps))
}

/// A piece of a `send` template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TemplatePart {
    Lit(Vec<u8>),
    Ph {
        /// The text between the braces, e.g. `rand.alnum:8#p`.
        expr: String,
        ph: Placeholder,
    },
}

/// A parsed `send` value.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct SendTemplate {
    pub parts: Vec<TemplatePart>,
}

/// A malformed `send` template.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum TemplateError {
    #[error("unterminated placeholder (missing `}}}}`)")]
    Unterminated,
    #[error("unknown placeholder `{{{{{0}}}}}`")]
    Unknown(String),
    #[error("bad length in `{{{{{0}}}}}`: must be 1..={MAX_RAND_LEN}")]
    BadLength(String),
    #[error("bad name in `{{{{{0}}}}}`: use [A-Za-z0-9_-]+")]
    BadName(String),
    #[error("`#{0}` is used with different kinds or lengths")]
    ConflictingName(String),
    #[error(transparent)]
    Escape(#[from] EscapeError),
}

/// One expanded placeholder, with its position in the bytes produced by [`SendTemplate::expand`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expansion {
    pub expr: String,
    pub value: String,
    pub off: usize,
    pub len: usize,
}

/// Values available to placeholders during one probe run.
pub struct ExpandCtx<'a> {
    pub target_host: &'a str,
    pub target_addr: &'a str,
    pub target_port: u16,
    pub client_addr: &'a str,
    pub client_port: u16,
    pub env: &'a dyn Env,
    /// Values of `#name` placeholders already drawn in this run.
    pub named: &'a mut HashMap<String, String>,
}

impl SendTemplate {
    /// Parses a `send` string: placeholders are split out first, escapes are decoded in the
    /// literal parts only.
    pub fn parse(s: &str) -> Result<Self, TemplateError> {
        let mut parts = Vec::new();
        let mut rest = s;
        let mut named: HashMap<String, (RandKind, usize)> = HashMap::new();
        while let Some(start) = rest.find("{{") {
            let (lit, after) = rest.split_at(start);
            if !lit.is_empty() {
                parts.push(TemplatePart::Lit(decode_escapes(lit)?));
            }
            let inner_and_rest = after.get(2..).unwrap_or("");
            let Some(end) = inner_and_rest.find("}}") else {
                return Err(TemplateError::Unterminated);
            };
            let expr = inner_and_rest.get(..end).unwrap_or("").trim().to_owned();
            let ph = parse_placeholder(&expr)?;
            if let Placeholder::Rand {
                kind,
                len,
                name: Some(n),
            } = &ph
            {
                match named.get(n) {
                    Some(prev) if *prev != (*kind, *len) => {
                        return Err(TemplateError::ConflictingName(n.clone()));
                    }
                    _ => {
                        named.insert(n.clone(), (*kind, *len));
                    }
                }
            }
            parts.push(TemplatePart::Ph { expr, ph });
            rest = inner_and_rest.get(end + 2..).unwrap_or("");
        }
        if !rest.is_empty() {
            parts.push(TemplatePart::Lit(decode_escapes(rest)?));
        }
        Ok(Self { parts })
    }

    /// Named random placeholders of this template with their kind and length.
    pub fn named(&self) -> Vec<(String, RandKind, usize)> {
        self.parts
            .iter()
            .filter_map(|p| match p {
                TemplatePart::Ph {
                    ph:
                        Placeholder::Rand {
                            kind,
                            len,
                            name: Some(n),
                        },
                    ..
                } => Some((n.clone(), *kind, *len)),
                _ => None,
            })
            .collect()
    }

    /// Lowest corpus format that has every placeholder of this template.
    pub fn min_format(&self) -> u32 {
        self.parts
            .iter()
            .map(|p| match p {
                TemplatePart::Ph { ph, .. } => ph.min_format(),
                TemplatePart::Lit(_) => 1,
            })
            .max()
            .unwrap_or(1)
    }

    /// Placeholders of this template (format 2 included).
    pub fn placeholders(&self) -> impl Iterator<Item = &Placeholder> {
        self.parts.iter().filter_map(|p| match p {
            TemplatePart::Ph { ph, .. } => Some(ph),
            TemplatePart::Lit(_) => None,
        })
    }

    /// Expands every placeholder into pieces (format 2): facts and variables must be known;
    /// computed lengths stay pieces until their regions are known ([`region_lengths`],
    /// [`flatten`]).
    pub fn pieces(&self, ctx: &mut ExpandCtx<'_>, v2: &V2Ctx<'_>) -> Result<Vec<Piece>, String> {
        let mut out = Vec::new();
        for part in &self.parts {
            match part {
                TemplatePart::Lit(b) => out.push(Piece::Bytes(b.clone(), None)),
                TemplatePart::Ph { expr, ph } => out.push(match ph {
                    Placeholder::Fact(path) => {
                        Piece::Bytes(fact_value(v2.facts, path)?.into_bytes(), Some(expr.clone()))
                    }
                    Placeholder::Var(name) => Piece::Bytes(
                        v2.vars
                            .get(name)
                            .cloned()
                            .ok_or_else(|| format!("variable {name} was not extracted"))?,
                        Some(expr.clone()),
                    ),
                    Placeholder::Len { region, enc } => Piece::Len {
                        expr: expr.clone(),
                        region: region.clone(),
                        enc: *enc,
                    },
                    Placeholder::Begin(r) => Piece::Begin(r.clone()),
                    Placeholder::End(r) => Piece::End(r.clone()),
                    other => {
                        Piece::Bytes(self.v1_value(other, ctx).into_bytes(), Some(expr.clone()))
                    }
                }),
            }
        }
        Ok(out)
    }

    fn v1_value(&self, ph: &Placeholder, ctx: &mut ExpandCtx<'_>) -> String {
        match ph {
            Placeholder::TargetHost => ctx.target_host.to_owned(),
            Placeholder::TargetAddr => ctx.target_addr.to_owned(),
            Placeholder::TargetPort => ctx.target_port.to_string(),
            Placeholder::ClientAddr => ctx.client_addr.to_owned(),
            Placeholder::ClientPort => ctx.client_port.to_string(),
            Placeholder::Rand { kind, len, name } => match name {
                Some(n) => {
                    if let Some(v) = ctx.named.get(n) {
                        v.clone()
                    } else {
                        let v = random_string(ctx.env, *kind, *len);
                        ctx.named.insert(n.clone(), v.clone());
                        v
                    }
                }
                None => random_string(ctx.env, *kind, *len),
            },
            Placeholder::Fact(_)
            | Placeholder::Var(_)
            | Placeholder::Len { .. }
            | Placeholder::Begin(_)
            | Placeholder::End(_) => String::new(),
        }
    }

    /// Produces the bytes to send and the record of every expansion (format 1: format-2
    /// placeholders, which need [`SendTemplate::pieces`], expand to nothing here).
    pub fn expand(&self, ctx: &mut ExpandCtx<'_>) -> (Vec<u8>, Vec<Expansion>) {
        let mut out = Vec::new();
        let mut exps = Vec::new();
        for part in &self.parts {
            match part {
                TemplatePart::Lit(b) => out.extend_from_slice(b),
                TemplatePart::Ph { expr, ph } => {
                    if ph.min_format() > 1 {
                        continue;
                    }
                    let value = self.v1_value(ph, ctx);
                    exps.push(Expansion {
                        expr: expr.clone(),
                        value: value.clone(),
                        off: out.len(),
                        len: value.len(),
                    });
                    out.extend_from_slice(value.as_bytes());
                }
            }
        }
        (out, exps)
    }
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_placeholder(expr: &str) -> Result<Placeholder, TemplateError> {
    match expr {
        "target.host" => return Ok(Placeholder::TargetHost),
        "target.addr" => return Ok(Placeholder::TargetAddr),
        "target.port" => return Ok(Placeholder::TargetPort),
        "client.addr" => return Ok(Placeholder::ClientAddr),
        "client.port" => return Ok(Placeholder::ClientPort),
        _ => {}
    }
    if let Some(path) = expr.strip_prefix("fact.") {
        let ok = !path.is_empty()
            && path.split('.').all(|seg| {
                !seg.is_empty()
                    && seg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            });
        return if ok {
            Ok(Placeholder::Fact(path.to_owned()))
        } else {
            Err(TemplateError::BadName(expr.to_owned()))
        };
    }
    if let Some(name) = expr.strip_prefix("var.") {
        return if valid_name(name) {
            Ok(Placeholder::Var(name.to_owned()))
        } else {
            Err(TemplateError::BadName(expr.to_owned()))
        };
    }
    for (prefix, marker) in [("begin:", true), ("end:", false)] {
        if let Some(name) = expr.strip_prefix(prefix) {
            if !valid_name(name) {
                return Err(TemplateError::BadName(expr.to_owned()));
            }
            return Ok(if marker {
                Placeholder::Begin(name.to_owned())
            } else {
                Placeholder::End(name.to_owned())
            });
        }
    }
    if let Some(rest) = expr.strip_prefix("len") {
        let (enc, name) = match rest.split_once(':') {
            Some((e, n)) => (e, n),
            None => return Err(TemplateError::Unknown(expr.to_owned())),
        };
        let enc = match enc {
            "" => LenEnc::Dec,
            ".hex" => LenEnc::Hex,
            ".u8" => LenEnc::U8,
            ".u16be" => LenEnc::U16Be,
            ".u16le" => LenEnc::U16Le,
            ".u24le" => LenEnc::U24Le,
            ".u32be" => LenEnc::U32Be,
            ".u32le" => LenEnc::U32Le,
            _ => return Err(TemplateError::Unknown(expr.to_owned())),
        };
        if !valid_name(name) {
            return Err(TemplateError::BadName(expr.to_owned()));
        }
        return Ok(Placeholder::Len {
            region: name.to_owned(),
            enc,
        });
    }
    let Some(spec) = expr.strip_prefix("rand.") else {
        return Err(TemplateError::Unknown(expr.to_owned()));
    };
    let (spec, name) = match spec.split_once('#') {
        Some((s, n)) => {
            if n.is_empty()
                || !n
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(TemplateError::BadName(expr.to_owned()));
            }
            (s, Some(n.to_owned()))
        }
        None => (spec, None),
    };
    let Some((kind, len)) = spec.split_once(':') else {
        return Err(TemplateError::Unknown(expr.to_owned()));
    };
    let kind = match kind {
        "alnum" => RandKind::Alnum,
        "hex" => RandKind::Hex,
        "digits" => RandKind::Digits,
        _ => return Err(TemplateError::Unknown(expr.to_owned())),
    };
    let len: usize = len
        .parse()
        .map_err(|_| TemplateError::BadLength(expr.to_owned()))?;
    if len == 0 || len > MAX_RAND_LEN {
        return Err(TemplateError::BadLength(expr.to_owned()));
    }
    Ok(Placeholder::Rand { kind, len, name })
}

/// Unbiased random string over the alphabet of `kind`, drawn from `env`.
pub fn random_string(env: &dyn Env, kind: RandKind, len: usize) -> String {
    let alphabet = kind.alphabet();
    let k = alphabet.len();
    // Largest multiple of k that fits in a byte; bytes above it are rejected.
    let limit = 256 - (256 % k);
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    while out.len() < len {
        env.fill_random(&mut buf);
        for &b in &buf {
            if out.len() >= len {
                break;
            }
            if usize::from(b) < limit
                && let Some(&c) = alphabet.get(usize::from(b) % k)
            {
                out.push(char::from(c));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    fn ctx<'a>(env: &'a TestEnv, named: &'a mut HashMap<String, String>) -> ExpandCtx<'a> {
        ExpandCtx {
            target_host: "www.example.test",
            target_addr: "192.0.2.1",
            target_port: 8080,
            client_addr: "192.0.2.9",
            client_port: 40000,
            env,
            named,
        }
    }

    #[test]
    fn parses_and_expands() {
        let t = SendTemplate::parse(
            "GET /{{rand.alnum:8#p}} HTTP/1.1\\r\\nHost: {{target.host}}:{{target.port}}\\r\\nX: {{rand.alnum:8#p}}{{ client.addr }}\\r\\n\\r\\n",
        )
        .unwrap();
        let env = TestEnv::default();
        let mut named = HashMap::new();
        let (bytes, exps) = t.expand(&mut ctx(&env, &mut named));
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.starts_with("GET /"));
        assert!(text.contains("Host: www.example.test:8080\r\n"));
        assert_eq!(exps.len(), 5);
        assert_eq!(exps[0].value, exps[3].value, "named placeholder repeats");
        assert_eq!(exps[0].value.len(), 8);
        for e in &exps {
            assert_eq!(&bytes[e.off..e.off + e.len], e.value.as_bytes());
        }
        assert_eq!(exps[4].value, "192.0.2.9");
    }

    #[test]
    fn fresh_values_without_name() {
        let t = SendTemplate::parse("{{rand.hex:16}}-{{rand.hex:16}}-{{rand.digits:5}}").unwrap();
        let env = TestEnv::default();
        let mut named = HashMap::new();
        let (_, exps) = t.expand(&mut ctx(&env, &mut named));
        assert_ne!(exps[0].value, exps[1].value);
        assert!(
            exps[0]
                .value
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert!(exps[2].value.bytes().all(|b| b.is_ascii_digit()));
    }

    #[test]
    fn rejects_bad_templates() {
        assert_eq!(
            SendTemplate::parse("{{target.host"),
            Err(TemplateError::Unterminated)
        );
        assert!(matches!(
            SendTemplate::parse("{{nope}}"),
            Err(TemplateError::Unknown(_))
        ));
        assert!(matches!(
            SendTemplate::parse("{{rand.alnum:0}}"),
            Err(TemplateError::BadLength(_))
        ));
        assert!(matches!(
            SendTemplate::parse("{{rand.alnum:99999}}"),
            Err(TemplateError::BadLength(_))
        ));
        assert!(matches!(
            SendTemplate::parse("{{rand.alnum:4#a b}}"),
            Err(TemplateError::BadName(_))
        ));
        assert!(matches!(
            SendTemplate::parse("{{rand.alnum:4#a}}{{rand.hex:4#a}}"),
            Err(TemplateError::ConflictingName(_))
        ));
        assert!(matches!(
            SendTemplate::parse("\\q"),
            Err(TemplateError::Escape(_))
        ));
    }

    #[test]
    fn literal_braces_via_escape() {
        let t = SendTemplate::parse("\\x7b\\x7bx}}").unwrap();
        assert_eq!(t.parts, vec![TemplatePart::Lit(b"{{x}}".to_vec())]);
    }
}
