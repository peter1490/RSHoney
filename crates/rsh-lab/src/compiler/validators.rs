//! A `304` answers the validator the reference sends, not any validator.
//!
//! Telling captured requests apart needs no more than the presence of `If-None-Match`, but a
//! server compares its value. When the requests of a `304` route sent exactly what their
//! answer states (`ETag` for `If-None-Match`, `Last-Modified` for `If-Modified-Since`), the
//! route asks for that value, written as the answer writes it (literals and persona facts);
//! a request with another one is not answered `304`.

use std::collections::BTreeSet;

use indexmap::IndexMap;
use rsh_profile::spec::{
    BytesMatchSpec, ConditionSpec, HeaderCondSpec, HeaderFactsSpec, HeaderSpec, OccurrenceSpec,
    RouteSpec, ValuePieceSpec, VariableSpec,
};
use rsh_profile::{ByteLit, TemplateSource};

use crate::compiler::RouteOut;
use crate::compiler::plan::ProbeIr;

/// (request header, response header that states the value it is compared with).
const VALIDATORS: [(&str, &str); 2] = [
    ("if-none-match", "etag"),
    ("if-modified-since", "last-modified"),
];

/// Narrows the condition of every `304` route to the values its answer states; returns how
/// many were narrowed.
pub(crate) fn narrow(routes: &mut [RouteOut], probes: &[ProbeIr<'_>]) -> usize {
    let mut narrowed = 0usize;
    'routes: for r in routes {
        if !is_not_modified(&r.spec) {
            continue;
        }
        let mut required = Vec::new();
        for (request, response) in VALIDATORS {
            match quoted(&r.members, probes, request, response) {
                Quoted::Unsent => {}
                Quoted::Otherwise => continue 'routes,
                how => {
                    let list = how == Quoted::InList;
                    let Some(condition) = states(&r.spec, request, response, list) else {
                        continue 'routes;
                    };
                    required.push(condition);
                }
            }
        }
        if required.is_empty() {
            continue;
        }
        let presence: Vec<&str> = VALIDATORS.iter().map(|(request, _)| *request).collect();
        let when = r.spec.when.take().and_then(|w| without(w, &presence));
        let required = match required.len() {
            1 => required.pop(),
            _ => Some(ConditionSpec::Any(required)),
        };
        r.spec.when = match (when, required) {
            (None, c) => c,
            (w, None) => w,
            (Some(ConditionSpec::All(mut v)), Some(c)) => {
                v.push(c);
                Some(ConditionSpec::All(v))
            }
            (Some(w), Some(c)) => Some(ConditionSpec::All(vec![w, c])),
        };
        narrowed = narrowed.saturating_add(1);
    }
    narrowed
}

/// Holds every `206` and `416` route to the `Range` values its members sent. What such a route
/// answers is what those values name: another value asks for other bytes, which only a change
/// learned over several resources can tell (`derive`).
pub(crate) fn hold_partial(routes: &mut [RouteOut], probes: &[ProbeIr<'_>]) {
    for r in routes {
        if !matches!(status_of(&r.spec), Some("206" | "416")) {
            continue;
        }
        let sent: BTreeSet<Vec<u8>> = r
            .members
            .iter()
            .filter_map(|&(pi, k)| {
                let exchange = probes.get(pi)?.exchanges.first()?.get(k)?;
                let (_, value) = exchange
                    .view
                    .headers
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(b"range"))?;
                Some(value.trim_ascii().to_vec())
            })
            .collect();
        if sent.is_empty() {
            continue;
        }
        let value = BytesMatchSpec {
            one_of: Some(sent.into_iter().map(ByteLit).collect()),
            ..BytesMatchSpec::default()
        };
        let held = ConditionSpec::Header(HeaderCondSpec {
            name: ByteLit(b"Range".to_vec()),
            name_case_sensitive: false,
            present: None,
            value: Some(value),
            occurrence: OccurrenceSpec::First,
            count: None,
        });
        let rest = r.spec.when.take().and_then(|w| without(w, &["range"]));
        r.spec.when = Some(match rest {
            None => ConditionSpec::All(vec![held]),
            Some(ConditionSpec::All(mut v)) => {
                v.push(held);
                ConditionSpec::All(v)
            }
            Some(other) => ConditionSpec::All(vec![other, held]),
        });
    }
}

/// How the members of a route sent one validator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Quoted {
    /// None sent it.
    Unsent,
    /// Every one that sent it sent exactly the value its answer states.
    Alone,
    /// Every one sent the value as an item of a list, some with other items.
    InList,
    /// Some sent something else.
    Otherwise,
}

fn status_of(spec: &RouteSpec) -> Option<&str> {
    match &spec.response.status {
        Some(TemplateSource::Text(t)) => t.split(' ').nth(1),
        _ => None,
    }
}

fn is_not_modified(spec: &RouteSpec) -> bool {
    status_of(spec) == Some("304")
}

/// How the requests of a route's members sent header `request`, compared with header
/// `response` of their answers.
fn quoted(
    members: &[(usize, usize)],
    probes: &[ProbeIr<'_>],
    request: &str,
    response: &str,
) -> Quoted {
    let mut how = Quoted::Unsent;
    for &(pi, k) in members {
        let Some(p) = probes.get(pi) else {
            return Quoted::Otherwise;
        };
        let Some(sent) = p.exchanges.first().and_then(|x| x.get(k)).and_then(|e| {
            e.view
                .headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(request.as_bytes()))
                .map(|(_, v)| v.as_ref())
        }) else {
            continue;
        };
        let Some(stated) = captured_header(p, k, response.as_bytes()) else {
            return Quoted::Otherwise;
        };
        if sent == stated {
            if how == Quoted::Unsent {
                how = Quoted::Alone;
            }
        } else if sent.split(|&b| b == b',').any(|i| i.trim_ascii() == stated) {
            how = Quoted::InList;
        } else {
            return Quoted::Otherwise;
        }
    }
    how
}

/// The value of header `name` in the captured answer to exchange `k` of a probe.
pub(crate) fn captured_header<'a>(p: &'a ProbeIr<'_>, k: usize, name: &[u8]) -> Option<&'a [u8]> {
    let (run, msg) = p.runs.first().zip(p.msgs.get(k))?;
    msg.headers.iter().find_map(|h| {
        let from = h.parts.first()?.range.start;
        let to = h.parts.last()?.range.end;
        let line = run.rx.get(from..to)?;
        let colon = line.iter().position(|&b| b == b':')?;
        line.get(..colon)?
            .eq_ignore_ascii_case(name)
            .then(|| line.get(colon.saturating_add(1)..))?
            .map(<[u8]>::trim_ascii)
    })
}

/// The condition that header `request` holds what the answer writes in header `response`.
fn states(spec: &RouteSpec, request: &str, response: &str, list: bool) -> Option<ConditionSpec> {
    let value = spec.response.headers.iter().find_map(|h| {
        let (name, value) = match h {
            HeaderSpec::Pair {
                name,
                value: TemplateSource::Text(v),
                ..
            } => (name.0.clone(), v.clone()),
            HeaderSpec::Raw(TemplateSource::Text(line)) => {
                let (n, v) = line.split_once(':')?;
                (n.as_bytes().to_vec(), v.trim_start().to_owned())
            }
            _ => return None,
        };
        name.eq_ignore_ascii_case(response.as_bytes())
            .then_some(value)
    })?;
    value_condition(request, &pieces(&value, &spec.vars)?, list)
}

/// A template as literals and facts; `None` when it holds anything else.
pub(crate) fn pieces(
    template: &str,
    vars: &IndexMap<String, VariableSpec>,
) -> Option<Vec<ValuePieceSpec>> {
    let mut out = Vec::new();
    let mut literal = String::new();
    let mut rest = template;
    while let Some(at) = rest.find('$') {
        literal.push_str(rest.get(..at)?);
        let after = rest.get(at.checked_add(1)?..)?;
        if let Some(escaped) = after.strip_prefix('$') {
            literal.push('$');
            rest = escaped;
            continue;
        }
        let (name, tail) = after.strip_prefix('{')?.split_once('}')?;
        let spec = vars.get(name)?;
        match (&spec.literal, &spec.fact) {
            (Some(l), None) => literal.push_str(std::str::from_utf8(&l.0).ok()?),
            (None, Some(fact)) => {
                if !literal.is_empty() {
                    let l = std::mem::take(&mut literal);
                    out.push(ValuePieceSpec::Literal(ByteLit(l.into_bytes())));
                }
                out.push(ValuePieceSpec::Fact(fact.clone()));
            }
            _ => return None,
        }
        rest = tail;
    }
    literal.push_str(rest);
    if !literal.is_empty() {
        out.push(ValuePieceSpec::Literal(ByteLit(literal.into_bytes())));
    }
    (!out.is_empty() && out.len() <= 16).then_some(out)
}

/// The condition that the first header `name` is `pieces`.
pub(crate) fn value_condition(
    name: &str,
    pieces: &[ValuePieceSpec],
    list: bool,
) -> Option<ConditionSpec> {
    Some(match pieces {
        [ValuePieceSpec::Literal(value)] if !list => ConditionSpec::Header(HeaderCondSpec {
            name: ByteLit(name.as_bytes().to_vec()),
            name_case_sensitive: false,
            present: None,
            value: Some(BytesMatchSpec {
                equals: Some(value.clone()),
                ..BytesMatchSpec::default()
            }),
            occurrence: OccurrenceSpec::First,
            count: None,
        }),
        [] => return None,
        _ => ConditionSpec::HeaderFacts(HeaderFactsSpec {
            name: ByteLit(name.as_bytes().to_vec()),
            equals: pieces.to_vec(),
            list,
        }),
    })
}

/// Whether `c` only says that one of `headers` is there.
fn only_presence(c: &ConditionSpec, headers: &[&str]) -> bool {
    match c {
        ConditionSpec::Header(h) => {
            h.present == Some(true)
                && h.value.is_none()
                && h.count.is_none()
                && headers
                    .iter()
                    .any(|n| h.name.0.eq_ignore_ascii_case(n.as_bytes()))
        }
        ConditionSpec::Any(v) => !v.is_empty() && v.iter().all(|c| only_presence(c, headers)),
        _ => false,
    }
}

/// `c` without its top-level demands that one of `headers` be there.
fn without(c: ConditionSpec, headers: &[&str]) -> Option<ConditionSpec> {
    if only_presence(&c, headers) {
        return None;
    }
    match c {
        ConditionSpec::All(mut v) => {
            v.retain(|c| !only_presence(c, headers));
            match v.len() {
                0 => None,
                1 => v.pop(),
                _ => Some(ConditionSpec::All(v)),
            }
        }
        other => Some(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn present(name: &str) -> ConditionSpec {
        ConditionSpec::Header(HeaderCondSpec {
            name: ByteLit(name.as_bytes().to_vec()),
            name_case_sensitive: false,
            present: Some(true),
            value: None,
            occurrence: OccurrenceSpec::Any,
            count: None,
        })
    }

    #[test]
    fn a_demand_for_presence_is_removed_and_the_rest_kept() {
        let either =
            ConditionSpec::Any(vec![present("If-None-Match"), present("If-Modified-Since")]);
        let other = present("User-Agent");
        let headers = ["if-none-match", "if-modified-since"];
        assert_eq!(without(either.clone(), &headers), None);
        assert_eq!(
            without(ConditionSpec::All(vec![other.clone(), either]), &headers),
            Some(other.clone())
        );
        assert_eq!(without(other.clone(), &headers), Some(other));
    }

    #[test]
    fn a_value_is_read_as_literals_and_facts_or_not_at_all() {
        let mut vars = IndexMap::new();
        vars.insert(
            "v3".to_owned(),
            VariableSpec {
                fact: Some("content_mtime.epoch_hex".into()),
                ..VariableSpec::default()
            },
        );
        assert_eq!(
            pieces("\"${v3}-5f\"", &vars),
            Some(vec![
                ValuePieceSpec::Literal(ByteLit(b"\"".to_vec())),
                ValuePieceSpec::Fact("content_mtime.epoch_hex".into()),
                ValuePieceSpec::Literal(ByteLit(b"-5f\"".to_vec())),
            ])
        );
        assert_eq!(
            pieces("a$$b", &vars),
            Some(vec![ValuePieceSpec::Literal(ByteLit(b"a$b".to_vec()))])
        );
        assert_eq!(pieces("${v9}", &vars), None);
        assert_eq!(pieces("${v3 | upper}", &vars), None);
    }
}
