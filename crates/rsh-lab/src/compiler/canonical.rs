//! Which spellings of a request target the reference treats as one: `canonical` of the profile,
//! learned from captured spellings.
//!
//! A step (percent-decoding, slash merging, dot segments, case, trailing slash, absolute form)
//! is kept only when a captured spelling it changes was answered exactly as its captured
//! canonical request was, with an answer that is not an error page, and no captured pair says
//! otherwise. Every captured pair of the final set is checked with the runtime's own
//! canonicalisation ([`rsh_profile::canonical_target`]).

use std::collections::BTreeMap;

use rsh_profile::canonical_target;
use rsh_profile::spec::{CanonicalSpec, CanonicalStep};

use crate::util::escape_bytes;

/// Most spellings compared (each step is tried against all of them).
const MAX_EVIDENCE: usize = 100_000;

/// One captured answer to a plain request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Spelled {
    /// `true`: over TLS.
    pub surface: bool,
    pub target: Vec<u8>,
    /// Method and request form, as one key.
    pub form: String,
    /// Everything a client sees of the answer.
    pub meaning: String,
    /// The answer without its header values ([`learn_address_host`]).
    pub shape: String,
    /// The answer is not an error: it shows which resource was meant.
    pub informative: bool,
    /// The `Host` is a name (`Some(false)`), an IP address (`Some(true)`) or neither.
    pub address: Option<bool>,
    /// `form` with the `Host` taken for a name.
    pub named_form: String,
}

/// What the captures show about spellings.
#[derive(Debug, Default)]
pub(crate) struct Learned {
    pub spec: CanonicalSpec,
    /// For the compile report.
    pub notes: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part {
    Step(CanonicalStep),
    AbsoluteForm,
}

/// The order in which the runtime applies them.
const PARTS: [Part; 8] = [
    Part::AbsoluteForm,
    Part::Step(CanonicalStep::PercentDecode),
    Part::Step(CanonicalStep::PercentDecodeUnreserved),
    Part::Step(CanonicalStep::MergeSlashes),
    Part::Step(CanonicalStep::DotSegments),
    Part::Step(CanonicalStep::BackslashToSlash),
    Part::Step(CanonicalStep::Lowercase),
    Part::Step(CanonicalStep::TrailingSlash),
];

fn spec_of(parts: &[Part]) -> CanonicalSpec {
    CanonicalSpec {
        path: parts
            .iter()
            .filter_map(|p| match p {
                Part::Step(s) => Some(*s),
                Part::AbsoluteForm => None,
            })
            .collect(),
        absolute_form: parts.contains(&Part::AbsoluteForm),
        address_host: false,
    }
}

/// The captured answers by (surface, form, target).
type Index<'a> = BTreeMap<(bool, &'a str, &'a [u8]), &'a Spelled>;

/// The captured pairs a set of steps makes one: (confirmed informative pairs as
/// (spelled index, canonical target), contradictions).
fn judge(
    spec: &CanonicalSpec,
    evidence: &[Spelled],
    index: &Index<'_>,
) -> (Vec<usize>, Vec<(usize, Vec<u8>)>) {
    let (mut confirmed, mut against) = (Vec::new(), Vec::new());
    for (i, e) in evidence.iter().enumerate() {
        let Some(target) = canonical_target(spec, &e.target) else {
            continue;
        };
        let Some(c) = index.get(&(e.surface, e.form.as_str(), target.as_slice())) else {
            continue;
        };
        if c.meaning != e.meaning {
            against.push((i, target));
        } else if c.informative {
            confirmed.push(i);
        }
    }
    (confirmed, against)
}

/// Whether spelling `e` still reaches the same canonical request without `part`.
fn reaches_without(parts: &[Part], part: Part, e: &Spelled) -> bool {
    let full = canonical_target(&spec_of(parts), &e.target);
    let rest: Vec<Part> = parts.iter().copied().filter(|p| *p != part).collect();
    full == canonical_target(&spec_of(&rest), &e.target)
}

pub(crate) fn learn(evidence: &[Spelled]) -> Learned {
    let mut out = Learned::default();
    let evidence = evidence
        .get(..evidence.len().min(MAX_EVIDENCE))
        .unwrap_or(evidence);
    let index: Index<'_> = evidence
        .iter()
        .map(|e| ((e.surface, e.form.as_str(), e.target.as_slice()), e))
        .collect();
    let example = |against: &[(usize, Vec<u8>)]| -> String {
        against.first().map_or_else(String::new, |(i, c)| {
            let spelled = evidence.get(*i).map_or(&[][..], |e| e.target.as_slice());
            format!(
                "{} is not answered as {}",
                escape_bytes(spelled, 60),
                escape_bytes(c, 60)
            )
        })
    };
    // A step one captured pair contradicts on its own is out.
    let mut parts: Vec<Part> = Vec::new();
    for part in PARTS {
        let (_, against) = judge(&spec_of(&[part]), evidence, &index);
        if against.is_empty() {
            parts.push(part);
        } else {
            out.notes.push(format!(
                "canonical {part:?}: refused, {} captured pair(s) differ: {}",
                against.len(),
                example(&against)
            ));
        }
    }
    // Together: drop the step whose removal takes away the most contradictions.
    loop {
        let (_, against) = judge(&spec_of(&parts), evidence, &index);
        if against.is_empty() || parts.is_empty() {
            break;
        }
        let best = parts.iter().copied().min_by_key(|p| {
            let rest: Vec<Part> = parts.iter().copied().filter(|x| x != p).collect();
            judge(&spec_of(&rest), evidence, &index).1.len()
        });
        let Some(worst) = best else {
            break;
        };
        out.notes.push(format!(
            "canonical {worst:?}: refused, together with the others {}",
            example(&against)
        ));
        parts.retain(|p| *p != worst);
    }
    // Only the steps a confirmed pair needs, one removal at a time.
    loop {
        let (confirmed, _) = judge(&spec_of(&parts), evidence, &index);
        let needed = |part: Part| {
            confirmed.iter().any(|&i| {
                evidence
                    .get(i)
                    .is_some_and(|e| !reaches_without(&parts, part, e))
            })
        };
        let Some(idle) = parts.iter().copied().find(|p| !needed(*p)) else {
            break;
        };
        parts.retain(|p| *p != idle);
    }
    let (confirmed, _) = judge(&spec_of(&parts), evidence, &index);
    out.spec = spec_of(&parts);
    if !parts.is_empty() {
        let examples: Vec<String> = confirmed
            .iter()
            .filter_map(|&i| evidence.get(i))
            .take(6)
            .map(|e| escape_bytes(&e.target, 60))
            .collect();
        out.notes.push(format!(
            "canonical: {parts:?}, confirmed by {} captured pair(s), e.g. {}",
            confirmed.len(),
            examples.join(" ")
        ));
    }
    learn_address_host(evidence, &mut out);
    out
}

/// Whether a `Host` that is an IP address is served as a name is: some captured request shows
/// it for an answer that is not an error page, and no captured pair says otherwise. A header
/// value may name the host asked for, so status, header names and body are compared.
fn learn_address_host(evidence: &[Spelled], out: &mut Learned) {
    let named: BTreeMap<(bool, &str, &[u8]), &Spelled> = evidence
        .iter()
        .filter(|e| e.address == Some(false))
        .map(|e| ((e.surface, e.named_form.as_str(), e.target.as_slice()), e))
        .collect();
    let (mut confirmed, mut against) = (0usize, Vec::new());
    for e in evidence.iter().filter(|e| e.address == Some(true)) {
        let Some(n) = named.get(&(e.surface, e.named_form.as_str(), e.target.as_slice())) else {
            continue;
        };
        if n.shape != e.shape {
            against.push(e);
        } else if e.informative {
            confirmed = confirmed.saturating_add(1);
        }
    }
    if let Some(e) = against.first() {
        out.notes.push(format!(
            "canonical address_host: refused, {} captured pair(s) differ, e.g. {}",
            against.len(),
            escape_bytes(&e.target, 60)
        ));
    } else if confirmed > 0 {
        out.spec.address_host = true;
        out.notes.push(format!(
            "canonical: a Host that is an IP address is served as a name is, confirmed by \
             {confirmed} captured pair(s)"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(target: &str, meaning: &str) -> Spelled {
        Spelled {
            surface: false,
            target: target.as_bytes().to_vec(),
            form: "GET 1.1".into(),
            meaning: meaning.to_owned(),
            shape: meaning.to_owned(),
            informative: !meaning.starts_with('4'),
            address: Some(false),
            named_form: "GET 1.1".into(),
        }
    }

    #[test]
    fn a_step_every_pair_confirms_is_learned() {
        let e = [
            at("/a.html", "200 a"),
            at("//a.html", "200 a"),
            at("/x/../a.html", "200 a"),
            at("/A.HTML", "404"),
            at("/nothing", "404"),
            at("//nothing", "404"),
        ];
        let got = learn(&e).spec;
        assert_eq!(
            got.path,
            [CanonicalStep::MergeSlashes, CanonicalStep::DotSegments]
        );
        assert!(!got.absolute_form);
    }

    #[test]
    fn one_captured_pair_against_refuses_the_step() {
        // Case matters for one of two files: not a rule.
        let e = [
            at("/a", "200 a"),
            at("/A", "200 a"),
            at("/b", "200 b"),
            at("/B", "404"),
        ];
        assert!(learn(&e).spec.is_empty());
    }

    #[test]
    fn an_error_page_that_matches_shows_nothing() {
        let e = [at("/nothing", "404"), at("//nothing", "404")];
        assert!(learn(&e).spec.is_empty());
    }

    #[test]
    fn the_narrower_escape_step_is_preferred() {
        let e = [at("/a", "200 a"), at("/%61", "200 a")];
        assert_eq!(
            learn(&e).spec.path,
            [CanonicalStep::PercentDecodeUnreserved]
        );
        // An escaped slash that is read as one needs the wider step.
        let e = [
            at("/d/a", "200 a"),
            at("/d%2Fa", "200 a"),
            at("/%64/a", "200 a"),
        ];
        assert_eq!(learn(&e).spec.path, [CanonicalStep::PercentDecode]);
    }

    #[test]
    fn absolute_form_is_learned_from_its_pairs() {
        let e = [at("/r", "200 r"), at("http://h.example/r", "200 r")];
        assert!(learn(&e).spec.absolute_form);
    }

    #[test]
    fn an_address_host_is_learned_and_one_difference_refuses_it() {
        let ip = |target: &str, meaning: &str| Spelled {
            address: Some(true),
            form: "GET 1.1 ip".into(),
            ..at(target, meaning)
        };
        let learned = learn(&[at("/", "200 a"), ip("/", "200 a")]);
        assert!(learned.spec.address_host);
        let refused = learn(&[
            at("/", "200 a"),
            ip("/", "200 a"),
            at("/b", "200 b"),
            ip("/b", "404"),
        ]);
        assert!(!refused.spec.address_host);
        // An error page both ways shows nothing.
        assert!(!learn(&[at("/x", "404"), ip("/x", "404")]).spec.address_host);
    }
}
