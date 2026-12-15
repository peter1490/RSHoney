//! Field classification → runtime generator (docs/03 §4.3, §4.4).
//!
//! Every class either maps to an `rsh-profile` generator or source, or is a compile error that
//! names the field and the probe. Nothing is approximated.

use rsh_profile::spec::{
    AlphabetSpec, Base64Spec, CharsSpec, ClockSpec, CounterSpec, GuidSpec, NumberBaseSpec,
    NumberFormatSpec, RandomSpec, TimeFormatSpec, TimeSourceSpec, TimeUnitSpec, UnixTimeSpec,
    UptimeSpec, ValueScope, VariableSpec,
};
use rsh_profile::{TemplateSource, escape_template};

use crate::analysis::classify::sources;
use crate::analysis::model::{Field, FieldClass, StateSource};
use crate::capture::view::RunView;
use crate::compiler::request::ExchangeView;
use crate::compiler::timefmt;
use crate::recognise::{Alphabet, Structure, Transform};
use crate::target::TargetDef;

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
            return Err("random binary bytes: no runtime generator draws arbitrary bytes".into());
        }
    })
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

fn random_chars(length: usize, alphabet: AlphabetSpec) -> VariableSpec {
    VariableSpec {
        random: Some(RandomSpec::Chars(CharsSpec { length, alphabet })),
        ..VariableSpec::default()
    }
}

/// Request parts a reflected value may come from, for one run: (expression, value).
fn request_parts(r: &RunReq<'_>) -> Vec<(String, Vec<u8>)> {
    let v = &r.exchange.view;
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    for (n, val) in r.params {
        out.push((format!("param.{n}"), val.clone()));
    }
    let ok_name = |n: &[u8]| {
        !n.is_empty()
            && n.iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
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
        if seen.contains(&ln) || !ok_name(n) {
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
            if ok_name(k) && !val.iter().any(|b| matches!(b, b'%' | b'+')) {
                out.push((
                    format!("req.query.{}", String::from_utf8_lossy(k)),
                    val.to_vec(),
                ));
            }
        }
    }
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
                return Err(format!(
                    "random value of varying length {len_min}..{len_max}: no runtime generator draws variable-length values"
                ));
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
        FieldClass::Enumerated { values } => Err(format!(
            "one of {} enumerated values: no runtime generator chooses among fixed values",
            values.len()
        )),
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
                _ => locate(source, f.step, input.runs)?,
            };
            Ok(Generated::Expr {
                expr: format!("{part}{flt}"),
                route_vars: Vec::new(),
                facts: Vec::new(),
                note: format!("reflects {part}{flt}"),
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
