//! Field classification → runtime generator (docs/03 §4.3, §4.4).
//!
//! Every class either maps to an `rsh-profile` generator or source, or is a compile error that
//! names the field and the probe. Nothing is approximated.

use rsh_profile::spec::{
    AlphabetSpec, Base64Spec, BytesEncodingSpec, CharsRangeSpec, CharsSpec, ClockSpec, CounterSpec,
    GuidSpec, IntegerSpec, NumberBaseSpec, NumberFormatSpec, OneOfSpec, RandomBytesSpec,
    RandomSpec, TimeFormatSpec, TimeSourceSpec, TimeUnitSpec, UnixTimeSpec, UptimeSpec, ValueScope,
    VariableSpec,
};
use rsh_profile::{HttpRequestView, TemplateSource, escape_template};

use crate::analysis::classify::sources;
use crate::analysis::model::{Field, FieldClass, StateSource};
use crate::capture::view::RunView;
use crate::compiler::request::ExchangeView;
use crate::compiler::timefmt;
use crate::recognise::{Alphabet, Structure, Transform};
use crate::target::TargetDef;
use crate::util::{FORM_TYPE, form_fields};

/// A persona fact the compiled bundle reads.
#[derive(Clone, Debug, PartialEq)]
pub struct FactNeed {
    /// Dotted path.
    pub path: String,
    /// Value of the reference (illustrative persona).
    pub value: serde_json::Value,
    /// Why the fact exists.
    pub note: String,
}

/// What a field compiles to.
#[derive(Clone, Debug, PartialEq)]
pub enum Generated {
    /// `${expr}`, with the declarations it needs.
    Expr {
        expr: String,
        route_vars: Vec<(String, VariableSpec)>,
        facts: Vec<FactNeed>,
        /// Human description of the generator.
        note: String,
    },
    /// A chunk-size line: produced by the chunked framing.
    ChunkLength,
    /// The value of another field of the same connection (resolved by the flow builder).
    Echo { source: String },
    /// The field is a piece of a value the client sent in its body: the whole value is
    /// written back, with the fixed bytes `before` and `after` around the field.
    Within {
        part: String,
        before: Vec<u8>,
        after: Vec<u8>,
        note: String,
    },
}

/// Where a field sits in the response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Status,
    Header,
    Body,
}

/// One run of the probe, with the request this field's message answers.
#[derive(Clone, Copy, Debug)]
pub struct RunReq<'a> {
    pub run: &'a RunView,
    pub exchange: &'a ExchangeView,
    /// Parametric route parameters of this run (name, value).
    pub params: &'a [(String, Vec<u8>)],
}

/// Inputs of [`generate`].
pub struct GenInput<'a> {
    pub field: &'a Field,
    pub place: Place,
    /// Value of the field in the exemplar run.
    pub exemplar_value: &'a [u8],
    /// Target definition of the exemplar's capture (persona facts).
    pub target: &'a TargetDef,
    /// Every run of the probe, exemplar first.
    pub runs: &'a [RunReq<'a>],
}

/// Persona fact holding the host name a reference names on its own (`target.host` not taken
/// from the request).
pub const CANONICAL_HOST_FACT: &str = "canonical_host";

/// Issues route-local variable names.
#[derive(Debug, Default)]
pub struct Namer {
    n: usize,
}

impl Namer {
    /// Next name (`v1`, `v2`…).
    pub fn fresh(&mut self) -> String {
        self.n += 1;
        format!("v{}", self.n)
    }
}

/// Marker of a compile error that a runtime form rsh-profile does not offer yet would lift:
/// `<message> [needs runtime form: <form>]`. The compile report aggregates them
/// ([`runtime_need`]).
pub const NEEDS_MARKER: &str = " [needs runtime form: ";

/// `message`, marked as needing the runtime form `form`.
pub fn needs(form: &str, message: impl std::fmt::Display) -> String {
    format!("{message}{NEEDS_MARKER}{form}]")
}

/// The runtime form a compile error message names as missing, if any.
pub fn runtime_need(message: &str) -> Option<&str> {
    let at = message.rfind(NEEDS_MARKER)?;
    message
        .get(at + NEEDS_MARKER.len()..)?
        .strip_suffix(']')
        .filter(|f| !f.is_empty())
}

/// Smallest one-sided p-value of seeing at most `k` successes in `n` Bernoulli(`p`) trials.
fn binomial_cdf(k: usize, n: usize, p: f64) -> f64 {
    if !(0.0..=1.0).contains(&p) || k >= n {
        return 1.0;
    }
    let (lp, lq) = (p.ln(), (1.0 - p).ln());
    let mut ln_choose = 0.0f64;
    let mut total = 0.0f64;
    for i in 0..=k {
        if i > 0 {
            ln_choose += ((n - i + 1) as f64).ln() - (i as f64).ln();
        }
        let term = ln_choose + (i as f64) * lp + ((n - i) as f64) * lq;
        if term.is_finite() {
            total += term.exp();
        } else if p == 0.0 && i == 0 {
            total += 1.0;
        }
    }
    total.min(1.0)
}

/// Level below which the integer model of a variable-length number is refused.
const INTEGER_MODEL_ALPHA: f64 = 1e-3;

/// A uniformly drawn integer written without leading zeros, as a model of observed values of
/// varying length in `digits`, `hex-lower` or `hex-upper`: the range is `[base^(len_min-1),
/// hi]`, `hi` the smaller of `base^len_max - 1` and `2^k - 1` (`k` the bit length of the largest
/// value) that holds every value. Refused when a value has a leading zero, a value does not fit
/// an `i64`, or the values hold fewer of the longest length than the model draws (binomial, one
/// sided, at [`INTEGER_MODEL_ALPHA`]).
pub fn integer_model(alphabet: Alphabet, values: &[&[u8]]) -> Result<IntegerSpec, String> {
    let (radix, base, upper) = match alphabet {
        Alphabet::Digits => (10u32, NumberBaseSpec::Decimal, false),
        Alphabet::HexLower => (16, NumberBaseSpec::Hex, false),
        Alphabet::HexUpper => (16, NumberBaseSpec::Hex, true),
        other => {
            return Err(format!(
                "values of varying length in alphabet {other:?} are not integers"
            ));
        }
    };
    let mut nums: Vec<i128> = Vec::new();
    let (mut lmin, mut lmax) = (usize::MAX, 0usize);
    for v in values {
        if v.len() > 1 && v.first() == Some(&b'0') {
            return Err(
                "a value has a leading zero: not an integer written without padding".into(),
            );
        }
        let t = std::str::from_utf8(v).map_err(|_| "value is not text".to_owned())?;
        let n = i64::from_str_radix(t, radix)
            .map_err(|_| format!("value {t:?} is not a base-{radix} integer within 64 bits"))?;
        nums.push(i128::from(n));
        lmin = lmin.min(v.len());
        lmax = lmax.max(v.len());
    }
    let (Some(&max_v), true) = (nums.iter().max(), lmin <= lmax) else {
        return Err("no value".into());
    };
    let r = i128::from(radix);
    let pow = |e: usize| -> Option<i128> {
        let mut x: i128 = 1;
        for _ in 0..e {
            x = x.checked_mul(r)?;
        }
        Some(x)
    };
    let lo = if lmin <= 1 {
        0
    } else {
        pow(lmin - 1).ok_or("range overflow")?
    };
    let by_len = pow(lmax).ok_or("range overflow")? - 1;
    let bits = 128 - max_v.max(1).leading_zeros();
    let by_bits = (1i128 << bits) - 1;
    let hi = by_len.min(by_bits).min(i128::from(i64::MAX));
    if hi < max_v || hi < lo {
        return Err("no integer range holds every value".into());
    }
    // Share of longest-length values the model draws, against the share observed.
    let long_from = pow(lmax - 1).ok_or("range overflow")?.max(lo);
    let span = (hi - lo + 1) as f64;
    let p_long = ((hi - long_from + 1) as f64 / span).clamp(0.0, 1.0);
    let n = values.len();
    let k = values.iter().filter(|v| v.len() == lmax).count();
    let p = binomial_cdf(k, n, p_long);
    if p < INTEGER_MODEL_ALPHA {
        return Err(format!(
            "{k} of {n} values have the longest length where a uniform integer in [{lo}, {hi}] draws {:.0} % of them (p = {p:.1e}): the lengths are not those of an integer",
            p_long * 100.0
        ));
    }
    Ok(IntegerSpec {
        min: i64::try_from(lo).map_err(|_| "range overflow")?,
        max: i64::try_from(hi).map_err(|_| "range overflow")?,
        number: NumberFormatSpec {
            base,
            upper,
            width: 0,
        },
    })
}

/// Template filters equivalent to a lab transform (none for first-label transforms).
pub fn filters(t: Transform) -> Option<&'static str> {
    match t {
        Transform::Identity => Some(""),
        Transform::Lower => Some(" | lower"),
        Transform::Upper => Some(" | upper"),
        Transform::Hex => Some(" | hex"),
        Transform::HexUpper => Some(" | hex | upper"),
        Transform::Base64 => Some(" | base64"),
        Transform::UrlEncoded => Some(" | url"),
        Transform::FirstLabel | Transform::FirstLabelUpper => None,
    }
}

fn custom(chars: impl Iterator<Item = u8>) -> AlphabetSpec {
    AlphabetSpec::Custom(chars.map(char::from).collect())
}

/// Runtime alphabet for a lab alphabet, given the observed values.
pub fn alphabet_spec(a: Alphabet, values: &[&[u8]]) -> Result<AlphabetSpec, String> {
    let has_eq = values.iter().any(|v| v.contains(&b'='));
    Ok(match a {
        Alphabet::Digits => AlphabetSpec::Digits,
        Alphabet::HexLower => AlphabetSpec::HexLower,
        Alphabet::HexUpper => AlphabetSpec::HexUpper,
        Alphabet::Lower => AlphabetSpec::Lower,
        Alphabet::Upper => AlphabetSpec::Upper,
        Alphabet::AlnumLower => AlphabetSpec::LowerAlnum,
        Alphabet::AlnumUpper => AlphabetSpec::UpperAlnum,
        Alphabet::Alnum => AlphabetSpec::Alnum,
        Alphabet::HexMixed => custom(b"0123456789abcdefABCDEF".iter().copied()),
        Alphabet::Alpha => custom((b'a'..=b'z').chain(b'A'..=b'Z')),
        Alphabet::Base64Url if !has_eq => AlphabetSpec::Base64Url,
        Alphabet::Base64 if !has_eq => AlphabetSpec::Base64,
        Alphabet::Base64Url => custom(
            (b'A'..=b'Z')
                .chain(b'a'..=b'z')
                .chain(b'0'..=b'9')
                .chain(*b"-_="),
        ),
        Alphabet::Base64 => custom(
            (b'A'..=b'Z')
                .chain(b'a'..=b'z')
                .chain(b'0'..=b'9')
                .chain(*b"+/="),
        ),
        Alphabet::Printable => custom(0x20u8..=0x7e),
        Alphabet::Bytes => {
            return Err(needs(
                "random bytes",
                "random binary bytes: no runtime generator draws arbitrary bytes",
            ));
        }
    })
}

/// The values as a contiguous range of decimal integers written without leading zeros, every
/// integer of the range observed (at least two).
pub fn contiguous_integers(values: &[&[u8]]) -> Option<(i64, i64)> {
    let mut nums = std::collections::BTreeSet::new();
    for v in values {
        if v.is_empty() || (v.len() > 1 && v.first() == Some(&b'0')) {
            return None;
        }
        let n: i64 = std::str::from_utf8(v).ok()?.parse().ok()?;
        if n < 0 || !v.iter().all(u8::is_ascii_digit) {
            return None;
        }
        nums.insert(n);
    }
    let (&min, &max) = (nums.first()?, nums.last()?);
    let span = max.checked_sub(min)?.checked_add(1)?;
    (nums.len() >= 2 && usize::try_from(span).ok()? == nums.len()).then_some((min, max))
}

fn var(spec: VariableSpec) -> VariableSpec {
    spec
}

fn expr_var(
    namer: &mut Namer,
    spec: VariableSpec,
    filter: &str,
    note: String,
    facts: Vec<FactNeed>,
) -> Generated {
    let name = namer.fresh();
    Generated::Expr {
        expr: format!("{name}{filter}"),
        route_vars: vec![(name, spec)],
        facts,
        note,
    }
}

/// Longest random value and longest `one_of` value the runtime generates (rsh-profile).
const MAX_RANDOM_LENGTH: usize = 4096;
/// Most values of a `one_of` choice (rsh-profile).
const MAX_ONE_OF: usize = 4096;

fn random_chars(length: usize, alphabet: AlphabetSpec) -> VariableSpec {
    VariableSpec {
        random: Some(RandomSpec::Chars(CharsSpec { length, alphabet })),
        ..VariableSpec::default()
    }
}

/// The fields of a form body as the runtime reads them: the first value of each name an
/// expression can carry, decoded. Only a body that says it is a form is read.
pub(crate) fn form_values(v: &HttpRequestView) -> Vec<(Vec<u8>, Vec<u8>)> {
    if !is_form(v) {
        return Vec::new();
    }
    let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for field in form_fields(&v.body) {
        if is_param_name(&field.name) && !out.iter().any(|(n, _)| *n == field.name) {
            out.push((field.name, field.value));
        }
    }
    out
}

/// Whether the body says it is an urlencoded form.
pub(crate) fn is_form(v: &HttpRequestView) -> bool {
    v.headers.iter().any(|(n, val)| {
        n.eq_ignore_ascii_case(b"content-type")
            && val
                .get(..FORM_TYPE.len())
                .is_some_and(|t| t.eq_ignore_ascii_case(FORM_TYPE))
    })
}

/// The fields of a form body as the runtime gives them to `req.form.<n>`.
fn form_parts(v: &HttpRequestView) -> Vec<(String, Vec<u8>)> {
    form_values(v)
        .into_iter()
        .map(|(name, value)| {
            (
                format!("req.form.{}", String::from_utf8_lossy(&name)),
                value,
            )
        })
        .collect()
}

/// Most XML elements of one body a reflected value is looked for in.
const MAX_ELEMENTS: usize = 256;

/// The leaf elements of an XML body as the runtime gives them to `req.xml.<name>`: the text of
/// the first element of each name that holds no element, as sent.
fn xml_parts(v: &HttpRequestView) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let body: &[u8] = &v.body;
    if !body.trim_ascii_start().starts_with(b"<") {
        return out;
    }
    let mut at = 0usize;
    while let Some(open) = body
        .get(at..)
        .and_then(|r| r.iter().position(|&c| c == b'<'))
        .and_then(|i| at.checked_add(i))
    {
        at = open.saturating_add(1);
        if out.len() >= MAX_ELEMENTS {
            break;
        }
        let rest = body.get(at..).unwrap_or(&[]);
        let Some(end) = rest.iter().position(|&c| c == b'>') else {
            break;
        };
        let name = rest.get(..end).unwrap_or(&[]);
        if !is_param_name(name) {
            continue;
        }
        let text = rest.get(end.saturating_add(1)..).unwrap_or(&[]);
        let Some(stop) = text.iter().position(|&c| c == b'<') else {
            continue;
        };
        let close = [b"</", name, b">"].concat();
        let expr = format!("req.xml.{}", String::from_utf8_lossy(name));
        if text.get(stop..).is_some_and(|t| t.starts_with(&close))
            && !out.iter().any(|(n, _)| *n == expr)
        {
            out.push((expr, text.get(..stop).unwrap_or(&[]).to_vec()));
        }
    }
    out
}

/// A source name with the bytes before and after its value.
type Around = (String, Vec<u8>, Vec<u8>);

/// The form field or XML element that holds `source` with the same bytes around it in every
/// run: (expression, bytes before, bytes after).
fn locate_within(
    source: &str,
    step: usize,
    runs: &[RunReq<'_>],
) -> Option<(String, Vec<u8>, Vec<u8>)> {
    let mut candidates: Option<Vec<Around>> = None;
    for r in runs {
        let srcs = sources(r.run, step);
        let value = &srcs.iter().find(|(s, _)| s == source)?.1;
        let value = value.as_bytes();
        if value.is_empty() {
            return None;
        }
        let here: Vec<(String, Vec<u8>, Vec<u8>)> = request_parts(r)
            .into_iter()
            .filter(|(e, _)| e.starts_with("req.form.") || e.starts_with("req.xml."))
            .filter_map(|(e, part)| {
                let at = crate::util::find(&part, value)?;
                let before = part.get(..at)?.to_vec();
                let after = part.get(at.checked_add(value.len())?..)?.to_vec();
                (!before.is_empty() || !after.is_empty()).then_some((e, before, after))
            })
            .collect();
        candidates = Some(match candidates {
            None => here,
            Some(prev) => prev.into_iter().filter(|c| here.contains(c)).collect(),
        });
    }
    candidates?.into_iter().next()
}

/// A header, query or form name an expression can carry.
fn is_param_name(n: &[u8]) -> bool {
    !n.is_empty()
        && n.iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Request parts a reflected value may come from, for one run: (expression, value).
fn request_parts(r: &RunReq<'_>) -> Vec<(String, Vec<u8>)> {
    let v = &r.exchange.view;
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    for (n, val) in r.params {
        out.push((format!("param.{n}"), val.clone()));
    }
    if let Some((_, h)) = v
        .headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(b"host"))
    {
        out.push(("req.host".into(), h.to_vec()));
    }
    let mut seen: Vec<Vec<u8>> = Vec::new();
    for (n, val) in &v.headers {
        let ln = n.to_ascii_lowercase();
        if seen.contains(&ln) || !is_param_name(n) {
            continue;
        }
        seen.push(ln);
        out.push((
            format!("req.header.{}", String::from_utf8_lossy(n)),
            val.to_vec(),
        ));
    }
    let target: &[u8] = &v.target;
    let (path, query) = split_target(target);
    out.push(("req.target".into(), target.to_vec()));
    out.push(("req.path".into(), path.to_vec()));
    out.push(("req.query".into(), query.unwrap_or(&[]).to_vec()));
    if let Some(q) = query {
        for kv in q.split(|&b| b == b'&') {
            let mut it = kv.splitn(2, |&b| b == b'=');
            let k = it.next().unwrap_or(&[]);
            let val = it.next().unwrap_or(&[]);
            if is_param_name(k) && !val.iter().any(|b| matches!(b, b'%' | b'+')) {
                out.push((
                    format!("req.query.{}", String::from_utf8_lossy(k)),
                    val.to_vec(),
                ));
            }
        }
    }
    out.extend(form_parts(v));
    out.extend(xml_parts(v));
    out.push(("req.method".into(), v.method.to_vec()));
    out.push(("req.version".into(), v.version.to_vec()));
    out.push(("req.body".into(), v.body.to_vec()));
    out
}

/// Path and query of a request-target, as the runtime splits it.
pub fn split_target(target: &[u8]) -> (&[u8], Option<&[u8]>) {
    let mut rest = target;
    for scheme in [&b"http://"[..], b"https://"] {
        if rest.len() >= scheme.len()
            && rest
                .get(..scheme.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(scheme))
        {
            let after = rest.get(scheme.len()..).unwrap_or(&[]);
            let end = after
                .iter()
                .position(|&c| c == b'/' || c == b'?')
                .unwrap_or(after.len());
            rest = after.get(end..).unwrap_or(&[]);
            break;
        }
    }
    match rest.iter().position(|&c| c == b'?') {
        Some(q) => (
            rest.get(..q).unwrap_or(&[]),
            Some(rest.get(q + 1..).unwrap_or(&[])),
        ),
        None => (rest, None),
    }
}

/// Finds the request part equal to `source` in every run.
fn locate(source: &str, step: usize, runs: &[RunReq<'_>]) -> Result<String, String> {
    let mut candidates: Option<Vec<String>> = None;
    for r in runs {
        let srcs = sources(r.run, step);
        let Some((_, value)) = srcs.iter().find(|(s, _)| s == source) else {
            return Err(format!(
                "run {} has no request value {source}",
                r.run.run.run
            ));
        };
        let parts = request_parts(r);
        let here: Vec<String> = parts
            .into_iter()
            .filter(|(_, v)| v.as_slice() == value.as_bytes())
            .map(|(e, _)| e)
            .collect();
        candidates = Some(match candidates {
            None => here,
            Some(prev) => prev.into_iter().filter(|e| here.contains(e)).collect(),
        });
    }
    candidates
        .and_then(|c| c.into_iter().next())
        .ok_or_else(|| {
            format!("reflected value {source} is not a whole request part (header, parameter, path, query, body) in every run")
        })
}

fn time_unit(per_second: f64) -> Option<TimeUnitSpec> {
    let close = |x: f64| (per_second - x).abs() <= x * 0.02;
    if close(1.0) {
        Some(TimeUnitSpec::Seconds)
    } else if close(100.0) {
        Some(TimeUnitSpec::Centiseconds)
    } else if close(1000.0) {
        Some(TimeUnitSpec::Milliseconds)
    } else if close(1e6) {
        Some(TimeUnitSpec::Microseconds)
    } else {
        None
    }
}

fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    out.trim_matches('_').to_owned()
}

/// Clock offset of a written date. Dates are truncated to their resolution (a second, or a
/// minute without seconds), so `date - now` of a clock `off` ahead lies in `(off - r, off]`:
/// the offset is the median rounded *up* to the resolution. Formats with fractional seconds
/// round to the nearest second.
pub fn clock_offset(offset_s: f64, style: &crate::recognise::DateStyle) -> i64 {
    if !offset_s.is_finite() {
        return 0;
    }
    if style.frac_digits > 0 {
        return round_offset(offset_s);
    }
    let r = if style.seconds { 1.0 } else { 60.0 };
    // A millisecond of slack absorbs float noise on exact boundaries.
    let v = ((offset_s - 0.001) / r).ceil() * r;
    v.clamp(-1e12, 1e12) as i64
}

fn round_offset(offset_s: f64) -> i64 {
    if offset_s.is_finite() {
        offset_s.round().clamp(-1e12, 1e12) as i64
    } else {
        0
    }
}

/// Compiles one field. `namer` issues the route's variable names.
pub async fn generate(input: &GenInput<'_>, namer: &mut Namer) -> Result<Generated, String> {
    let f = input.field;
    let examples: Vec<&[u8]> = f.examples.iter().map(|e| e.as_bytes()).collect();
    match &f.class {
        FieldClass::Time {
            style, offset_s, ..
        } => {
            let mut ex = examples.clone();
            if !ex.contains(&input.exemplar_value) {
                ex.push(input.exemplar_value);
            }
            let format = timefmt::verified_format(style, &ex).await?;
            let off = clock_offset(*offset_s, style);
            Ok(expr_var(
                namer,
                var(VariableSpec {
                    clock: Some(ClockSpec {
                        format: format.clone(),
                        offset_secs: off,
                    }),
                    ..VariableSpec::default()
                }),
                "",
                format!("clock {format:?} offset {off:+}s"),
                Vec::new(),
            ))
        }
        FieldClass::Epoch { unit, offset_s, .. } => {
            let u = match unit.as_str() {
                "s" => TimeUnitSpec::Seconds,
                "ms" => TimeUnitSpec::Milliseconds,
                "us" => TimeUnitSpec::Microseconds,
                other => return Err(format!("Unix time in unit {other:?}: no runtime unit")),
            };
            let off = round_offset(*offset_s);
            Ok(expr_var(
                namer,
                VariableSpec {
                    clock: Some(ClockSpec {
                        format: TimeFormatSpec::Unix(UnixTimeSpec {
                            unit: u,
                            number: NumberFormatSpec::default(),
                        }),
                        offset_secs: off,
                    }),
                    ..VariableSpec::default()
                },
                "",
                format!("clock unix ({unit}) offset {off:+}s"),
                Vec::new(),
            ))
        }
        FieldClass::Elapsed {
            per_second,
            origin_unix,
        } => {
            let unit = time_unit(*per_second).ok_or_else(|| {
                format!("elapsed counter at {per_second}/s: no runtime unit (1, 100, 1000, 10^6 per second)")
            })?;
            let boot = origin_unix.round() as i64;
            let path = "instance.boot_unix".to_owned();
            Ok(expr_var(
                namer,
                VariableSpec {
                    uptime: Some(UptimeSpec {
                        boot: TimeSourceSpec::Fact(path.clone()),
                        unit,
                        number: NumberFormatSpec::default(),
                    }),
                    ..VariableSpec::default()
                },
                "",
                format!("uptime since fact {path}"),
                vec![FactNeed {
                    path,
                    value: serde_json::Value::from(boot),
                    note:
                        "boot time of the instance (Unix seconds); elapsed counters derive from it"
                            .into(),
                }],
            ))
        }
        FieldClass::Counter {
            base,
            width,
            step_min,
            ..
        } => {
            let (nb, radix) = match base {
                10 => (NumberBaseSpec::Decimal, 10),
                16 => (NumberBaseSpec::Hex, 16),
                b => return Err(format!("counter in base {b}: no runtime number base")),
            };
            let text = std::str::from_utf8(input.exemplar_value)
                .map_err(|_| "counter value is not text".to_owned())?;
            let start = i64::from_str_radix(text, radix)
                .map_err(|_| format!("counter value {text:?} is not a base-{radix} number"))?;
            let step = i64::try_from((*step_min).max(1)).unwrap_or(1);
            let upper = input
                .exemplar_value
                .iter()
                .any(|b| (b'A'..=b'F').contains(b));
            let w = u8::try_from(width.unwrap_or(0)).unwrap_or(0);
            Ok(expr_var(
                namer,
                VariableSpec {
                    counter: Some(CounterSpec {
                        start,
                        step,
                        scope: ValueScope::Decoy,
                        number: NumberFormatSpec {
                            base: nb,
                            upper,
                            width: w,
                        },
                    }),
                    ..VariableSpec::default()
                },
                "",
                format!("counter from {start} step {step}"),
                Vec::new(),
            ))
        }
        FieldClass::Random {
            alphabet,
            len_min,
            len_max,
            structure,
            fixed,
            ..
        } => {
            if let Structure::Uuid { version, upper } = structure {
                let version4 = match version {
                    Some('4') => true,
                    None => false,
                    Some(v) => {
                        return Err(format!(
                            "UUID version {v}: the runtime generates version 4 or unversioned GUIDs only"
                        ));
                    }
                };
                return Ok(expr_var(
                    namer,
                    VariableSpec {
                        random: Some(RandomSpec::Guid(GuidSpec {
                            upper: *upper,
                            braces: false,
                            compact: false,
                            version4,
                        })),
                        ..VariableSpec::default()
                    },
                    "",
                    format!("random GUID (version4 {version4})"),
                    Vec::new(),
                ));
            }
            if len_min != len_max {
                let mut values = examples.clone();
                values.push(input.exemplar_value);
                return match integer_model(*alphabet, &values) {
                    Ok(spec) => {
                        let note = format!(
                            "random integer in [{}, {}] ({:?}), lengths {len_min}..{len_max}",
                            spec.min, spec.max, spec.number.base
                        );
                        Ok(expr_var(
                            namer,
                            VariableSpec {
                                random: Some(RandomSpec::Integer(spec)),
                                ..VariableSpec::default()
                            },
                            "",
                            note,
                            Vec::new(),
                        ))
                    }
                    Err(why) => {
                        // Characters (or bytes) of the observed alphabet, their number in the
                        // observed length range (uniform: the length distribution is not
                        // modelled).
                        if *len_max > MAX_RANDOM_LENGTH {
                            return Err(format!(
                                "random value of varying length {len_min}..{len_max} ({why}): runtime lengths are at most {MAX_RANDOM_LENGTH}"
                            ));
                        }
                        if !fixed.is_empty() {
                            return Err(needs(
                                "random characters with a length range",
                                format!(
                                    "random value of varying length {len_min}..{len_max} with {} fixed characters ({why}): no runtime form places fixed characters in a value of varying length",
                                    fixed.len()
                                ),
                            ));
                        }
                        let vals: Vec<&[u8]> = values.iter().map(|v| v.as_ref()).collect();
                        // Padding is not a character of the value: a length range of characters
                        // drawn from an alphabet holding `=` would put it anywhere.
                        if matches!(structure, Structure::Base64 { padded: true })
                            || (matches!(alphabet, Alphabet::Base64 | Alphabet::Base64Url)
                                && vals.iter().any(|v| v.contains(&b'=')))
                        {
                            return Err(format!(
                                "padded base64 value of varying length {len_min}..{len_max} ({why}): no generator keeps the padding at the end"
                            ));
                        }
                        let (random, note) = if *alphabet == Alphabet::Bytes {
                            (
                                RandomSpec::Bytes(RandomBytesSpec {
                                    min_length: *len_min,
                                    max_length: *len_max,
                                    encoding: BytesEncodingSpec::Raw,
                                }),
                                format!("random bytes, lengths {len_min}..{len_max} (uniform)"),
                            )
                        } else {
                            let alpha = alphabet_spec(*alphabet, &vals)?;
                            let note = format!(
                                "random chars {alpha:?}, lengths {len_min}..{len_max} (uniform)"
                            );
                            (
                                RandomSpec::CharsRange(CharsRangeSpec {
                                    min_length: *len_min,
                                    max_length: *len_max,
                                    alphabet: alpha,
                                }),
                                note,
                            )
                        };
                        Ok(expr_var(
                            namer,
                            VariableSpec {
                                random: Some(random),
                                ..VariableSpec::default()
                            },
                            "",
                            note,
                            Vec::new(),
                        ))
                    }
                };
            }
            let len = *len_min;
            if len == 0 || len > 4096 {
                return Err(format!(
                    "random value of length {len}: runtime lengths are 1..4096"
                ));
            }
            let mut values = examples.clone();
            values.push(input.exemplar_value);
            if matches!(structure, Structure::Base64 { padded: true })
                || (matches!(alphabet, Alphabet::Base64 | Alphabet::Base64Url)
                    && values.iter().any(|v| v.ends_with(b"=")))
            {
                let pads: std::collections::BTreeSet<usize> = values
                    .iter()
                    .map(|v| v.iter().rev().take_while(|&&b| b == b'=').count())
                    .collect();
                if pads.len() != 1 || len % 4 != 0 {
                    return Err(
                        "padded base64 value with varying padding: no runtime generator".into(),
                    );
                }
                let pad = pads.into_iter().next().unwrap_or(0);
                let bytes = (len / 4 * 3).saturating_sub(pad);
                let url_safe = *alphabet == Alphabet::Base64Url;
                return Ok(expr_var(
                    namer,
                    VariableSpec {
                        random: Some(RandomSpec::Base64(Base64Spec {
                            bytes,
                            url_safe,
                            pad: true,
                        })),
                        ..VariableSpec::default()
                    },
                    "",
                    format!("random base64 of {bytes} bytes"),
                    Vec::new(),
                ));
            }
            if *alphabet == Alphabet::Bytes && fixed.is_empty() {
                return Ok(expr_var(
                    namer,
                    VariableSpec {
                        random: Some(RandomSpec::Bytes(RandomBytesSpec {
                            min_length: len,
                            max_length: len,
                            encoding: BytesEncodingSpec::Raw,
                        })),
                        ..VariableSpec::default()
                    },
                    "",
                    format!("random {len} bytes"),
                    Vec::new(),
                ));
            }
            let alpha = alphabet_spec(*alphabet, &values)?;
            if fixed.is_empty() {
                return Ok(expr_var(
                    namer,
                    random_chars(len, alpha.clone()),
                    "",
                    format!("random {len} chars {alpha:?}"),
                    Vec::new(),
                ));
            }
            // Literal fixed characters between random runs.
            let mut text = Vec::new();
            let mut route_vars = Vec::new();
            let mut pos = 0usize;
            let mut fixed_sorted = fixed.clone();
            fixed_sorted.sort_by_key(|fc| fc.pos);
            let flush_run = |from: usize,
                             to: usize,
                             text: &mut Vec<u8>,
                             vars: &mut Vec<(String, VariableSpec)>,
                             namer: &mut Namer| {
                if to > from {
                    let n = namer.fresh();
                    text.extend_from_slice(format!("${{{n}}}").as_bytes());
                    vars.push((n, random_chars(to - from, alpha.clone())));
                }
            };
            for fc in &fixed_sorted {
                if fc.pos >= len {
                    return Err(format!("fixed character at {} beyond length {len}", fc.pos));
                }
                flush_run(pos, fc.pos, &mut text, &mut route_vars, namer);
                text.extend_from_slice(&escape_template(&[fc.byte]));
                pos = fc.pos + 1;
            }
            flush_run(pos, len, &mut text, &mut route_vars, namer);
            let name = namer.fresh();
            let tpl = match String::from_utf8(text) {
                Ok(s) => TemplateSource::Text(s),
                Err(_) => return Err("fixed characters are not text".into()),
            };
            route_vars.push((
                name.clone(),
                VariableSpec {
                    template: Some(tpl),
                    ..VariableSpec::default()
                },
            ));
            Ok(Generated::Expr {
                expr: name,
                route_vars,
                facts: Vec::new(),
                note: format!("random {len} chars {alpha:?} with {} fixed", fixed.len()),
            })
        }
        FieldClass::Enumerated { values } => {
            let vals: Vec<&[u8]> = values.iter().map(|v| v.as_bytes()).collect();
            match contiguous_integers(&vals) {
                Some((min, max)) => Ok(expr_var(
                    namer,
                    VariableSpec {
                        random: Some(RandomSpec::Integer(IntegerSpec {
                            min,
                            max,
                            number: NumberFormatSpec::default(),
                        })),
                        ..VariableSpec::default()
                    },
                    "",
                    format!("random integer in [{min}, {max}] (every value observed)"),
                    Vec::new(),
                )),
                None => {
                    if values.is_empty()
                        || values.len() > MAX_ONE_OF
                        || values
                            .iter()
                            .any(|v| v.as_bytes().len() > MAX_RANDOM_LENGTH)
                    {
                        return Err(format!(
                            "one of {} enumerated values: the runtime chooses among 1..{MAX_ONE_OF} values of at most {MAX_RANDOM_LENGTH} bytes",
                            values.len()
                        ));
                    }
                    Ok(expr_var(
                        namer,
                        VariableSpec {
                            random: Some(RandomSpec::OneOf(OneOfSpec {
                                values: values
                                    .iter()
                                    .map(|v| rsh_profile::ByteLit(v.as_bytes().to_vec()))
                                    .collect(),
                                weights: Vec::new(),
                            })),
                            ..VariableSpec::default()
                        },
                        "",
                        format!(
                            "one of {} observed values (uniform: frequencies not modelled)",
                            values.len()
                        ),
                        Vec::new(),
                    ))
                }
            }
        }
        FieldClass::Persona {
            fact, transform, ..
        } => {
            let vs = input
                .target
                .facts
                .get(fact)
                .ok_or_else(|| format!("the reference target has no persona fact {fact:?}"))?;
            let idx = vs
                .iter()
                .position(|v| transform.apply(v).as_bytes() == input.exemplar_value)
                .ok_or_else(|| {
                    format!("the exemplar value does not equal persona fact {fact} ({transform:?})")
                })?;
            let list = vs.len() > 1;
            let (path, value, filter, note) = match filters(*transform) {
                Some(flt) => (
                    fact.clone(),
                    if list {
                        serde_json::Value::from(vs.clone())
                    } else {
                        serde_json::Value::from(vs.first().cloned().unwrap_or_default())
                    },
                    flt,
                    format!("persona fact {fact}"),
                ),
                None => {
                    let derived: Vec<String> =
                        vs.iter().map(|v| Transform::FirstLabel.apply(v)).collect();
                    let flt = if *transform == Transform::FirstLabelUpper {
                        " | upper"
                    } else {
                        ""
                    };
                    (
                        format!("{fact}_first_label"),
                        if list {
                            serde_json::Value::from(derived)
                        } else {
                            serde_json::Value::from(derived.first().cloned().unwrap_or_default())
                        },
                        flt,
                        format!("first DNS label of persona fact {fact}"),
                    )
                }
            };
            let read = if list {
                format!("{path}.{idx}")
            } else {
                path.clone()
            };
            Ok(expr_var(
                namer,
                VariableSpec {
                    fact: Some(read.clone()),
                    ..VariableSpec::default()
                },
                filter,
                format!("fact {read}{filter}"),
                vec![FactNeed { path, value, note }],
            ))
        }
        FieldClass::Client {
            source, transform, ..
        } => {
            let flt = filters(*transform).ok_or_else(|| {
                format!("reflection of {source} through {transform:?}: no runtime filter takes a first DNS label")
            })?;
            let part = match source.as_str() {
                "client.addr" => "req.peer_ip".to_owned(),
                "client.port" => "req.peer_port".to_owned(),
                "target.addr" => "req.local_ip".to_owned(),
                "target.port" => "req.local_port".to_owned(),
                // The reference's own host name: from the request when the request carries it,
                // otherwise a persona fact (the decoy's canonical host name).
                "target.host" => match locate(source, f.step, input.runs) {
                    Ok(p) => p,
                    Err(_) => {
                        let value = String::from_utf8(input.exemplar_value.to_vec())
                            .map_err(|_| "target host value is not text".to_owned())?;
                        return Ok(expr_var(
                            namer,
                            VariableSpec {
                                fact: Some(CANONICAL_HOST_FACT.into()),
                                ..VariableSpec::default()
                            },
                            flt,
                            format!("fact {CANONICAL_HOST_FACT}{flt}"),
                            vec![FactNeed {
                                path: CANONICAL_HOST_FACT.into(),
                                value: serde_json::Value::from(value),
                                note: "host name the reference names without reading it from the request".into(),
                            }],
                        ));
                    }
                },
                other => match other.strip_prefix("form:") {
                    Some(name) => format!("req.form.{name}"),
                    None => match locate(source, f.step, input.runs) {
                        Ok(p) => p,
                        Err(e) => {
                            let found = locate_within(source, f.step, input.runs)
                                .filter(|_| flt.is_empty());
                            let Some((part, before, after)) = found else {
                                return Err(e);
                            };
                            let escaped =
                                if part.starts_with("req.form.") && input.place == Place::Body {
                                    " | html"
                                } else {
                                    ""
                                };
                            return Ok(Generated::Within {
                                note: format!(
                                    "reflects {part}{escaped}, the drawn value being part of it"
                                ),
                                part: format!("{part}{escaped}"),
                                before,
                                after,
                            });
                        }
                    },
                },
            };
            // What a client typed into a form comes back with its markup escaped, as any web
            // application writes it into a page. The captured values hold none, so their
            // bytes are the same either way.
            let escaped = if part.starts_with("req.form.") && input.place == Place::Body {
                " | html"
            } else {
                ""
            };
            Ok(Generated::Expr {
                expr: format!("{part}{flt}{escaped}"),
                route_vars: Vec::new(),
                facts: Vec::new(),
                note: format!("reflects {part}{flt}{escaped}"),
            })
        }
        FieldClass::Length { of, base } => match (of.as_str(), base) {
            ("body", 10) if input.place != Place::Body => Ok(Generated::Expr {
                expr: "body.length".into(),
                route_vars: Vec::new(),
                facts: Vec::new(),
                note: "body length (computed by the runtime)".into(),
            }),
            ("chunk", 16) => Ok(Generated::ChunkLength),
            _ => Err(format!(
                "length of {of} in base {base} inside the {:?}: the runtime computes body lengths in the head only",
                input.place
            )),
        },
        FieldClass::State {
            source: StateSource::Echo { field },
        } => Ok(Generated::Echo {
            source: field.clone(),
        }),
        FieldClass::State {
            source: StateSource::Condition { by_label },
        } => Err(format!(
            "value depends on prior history ({} labelled histories) but no request in the probe is shown to set it",
            by_label.len()
        )),
        FieldClass::Explained { note, as_class } => match as_class.as_deref() {
            Some("per-instance" | "random-per-instance" | "instance" | "persona") => {
                let path = format!("instance.{}", slug(&f.id));
                let value = String::from_utf8(input.exemplar_value.to_vec())
                    .map_err(|_| "per-instance value is not text".to_owned())?;
                Ok(expr_var(
                    namer,
                    VariableSpec {
                        fact: Some(path.clone()),
                        ..VariableSpec::default()
                    },
                    "",
                    format!("per-instance fact {path}"),
                    vec![FactNeed {
                        path,
                        value: serde_json::Value::from(value),
                        note: format!("explained as per-instance: {note}"),
                    }],
                ))
            }
            other => Err(format!(
                "explained field ({note}) with class {other:?}: only per-instance explanations map to a runtime generator"
            )),
        },
        FieldClass::Unclassified { reason, .. } => Err(format!("unclassified field: {reason}")),
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod xml_tests {
    use super::*;

    #[test]
    fn leaf_elements_of_an_xml_body_are_request_parts() {
        let view = HttpRequestView::new("POST", bytes::Bytes::from_static(b"/xmlrpc.php"))
            .with_body(bytes::Bytes::from_static(
                b"<?xml version=\"1.0\"?><methodCall><methodName>a.b</methodName>\
                  <params><param><value>1</value></param></params></methodCall>",
            ));
        assert_eq!(
            xml_parts(&view),
            vec![
                ("req.xml.methodName".to_owned(), b"a.b".to_vec()),
                ("req.xml.value".to_owned(), b"1".to_vec()),
            ]
        );
        let other = HttpRequestView::new("POST", bytes::Bytes::from_static(b"/"))
            .with_body(bytes::Bytes::from_static(b"log=<a>b</a>"));
        assert!(xml_parts(&other).is_empty());
        // The name of an outer element is not the text of the leaf of that name.
        let nested = HttpRequestView::new("POST", bytes::Bytes::from_static(b"/")).with_body(
            bytes::Bytes::from_static(b"<r><name><first>q</first></name><name>VALUE</name></r>"),
        );
        assert_eq!(
            xml_parts(&nested),
            vec![
                ("req.xml.first".to_owned(), b"q".to_vec()),
                ("req.xml.name".to_owned(), b"VALUE".to_vec()),
            ]
        );
    }
}
