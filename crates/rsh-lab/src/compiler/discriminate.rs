//! Routes that share a match key (same raw method and target, different responses) are told
//! apart by an ordered decision list.
//!
//! The runtime tries routes of one key by priority and takes the first whose condition holds.
//! The compiler repeatedly puts first a route each of whose members has a conjunction of
//! request features, held by every run of that member, that no run of the other remaining
//! routes satisfies (greedy: the feature excluding most of what is left first, simpler on
//! ties). The route left last is the key's default and needs no condition.
//!
//! Routes are first looked for among those told apart by what their requests have (a header,
//! its value, an anomaly), then also by what they lack, and only then by the number of header
//! lines ([`Terms`]). The plainest request of a key so stays its default, and a request no
//! capture holds is answered like it rather than like a conditional or partial one. Routes that no
//! request feature separates fall back to the request's position in its connection (a
//! request-count condition), then to connection history (the route that answered the
//! previous request); if neither separates them, they are reported as conflicts.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use rsh_profile::spec::{
    ConditionSpec, CountScopeSpec, FlowStateCondSpec, HeaderCondSpec, OccurrenceSpec,
    RequestCountSpec,
};
use rsh_profile::{ByteLit, FormSpec};

use crate::compiler::config::FormsConfig;
use crate::compiler::forms;
use crate::compiler::plan::SESSION_FLOW;
use crate::compiler::plan::{self, Feature, ProbeIr};
use crate::compiler::request::{asks_before_body, head_view};
use crate::compiler::{FlowReport, RouteOut, flow_name};

/// Most separating features combined for one member.
const MAX_CONJUNCTION: usize = 8;

/// Largest compiled pattern of a header-value condition (bytes of the regex program).
const MAX_PATTERN_SIZE: usize = 1 << 20;

/// How a header-value condition is evaluated on another request: on the value that request
/// holds, as the runtime would, not by comparing features (a pattern holds for values other
/// than the one it was made from).
#[derive(Clone, Debug)]
struct ValueTest {
    /// Header name.
    name: Vec<u8>,
    equals: Option<Vec<u8>>,
    regex: Option<regex::bytes::Regex>,
}

impl ValueTest {
    /// The test of a header-value feature; `None` for other features. `Err` when its pattern
    /// does not compile (the feature is then not used).
    fn of(f: &Feature) -> Result<Option<ValueTest>, ()> {
        let ConditionSpec::Header(h) = &f.cond else {
            return Ok(None);
        };
        let Some(v) = &h.value else {
            return Ok(None);
        };
        // The compiler's value features use `equals` or `regex` alone; anything else is
        // compared as a feature.
        let plain = !v.case_insensitive
            && v.normalise.is_empty()
            && v.one_of.is_none()
            && v.prefix.is_none()
            && v.suffix.is_none()
            && v.contains.is_none()
            && v.length.is_none();
        if !plain
            || h.occurrence != OccurrenceSpec::First
            || h.count.is_some()
            || h.present.is_some()
            || h.name_case_sensitive
        {
            return Ok(None);
        }
        let regex = match &v.regex {
            Some(re) => Some(
                regex::bytes::RegexBuilder::new(re)
                    .size_limit(MAX_PATTERN_SIZE)
                    .build()
                    .map_err(|_| ())?,
            ),
            None => None,
        };
        Ok(Some(ValueTest {
            name: h.name.0.clone(),
            equals: v.equals.as_ref().map(|e| e.0.clone()),
            regex,
        }))
    }

    /// Whether the first header of that name in `run` has a value the test accepts.
    fn holds(&self, run: &[Feature]) -> bool {
        let Some(value) = run.iter().find_map(|y| {
            header_present_name(&y.cond)
                .filter(|m| m.eq_ignore_ascii_case(&self.name))
                .map(|_| y.header_value.as_deref())
        }) else {
            return false;
        };
        let Some(value) = value else {
            // Value unknown: assume it may hold (the condition then does not separate).
            return true;
        };
        self.equals.as_ref().is_none_or(|e| e == value)
            && self.regex.as_ref().is_none_or(|r| r.is_match(value))
    }
}

/// One way a member's requests differ from other requests.
#[derive(Clone, Debug)]
enum Sep {
    /// A feature of every request of the member (with its value test for a header value).
    Has(Box<Feature>, Option<Box<ValueTest>>),
    /// A header (lower case) present in some other request and in no request of the member.
    Lacks(Vec<u8>),
    /// An anomaly of some other request that no request of the member has.
    LacksAnomaly(String),
}

impl Sep {
    fn rank(&self) -> u8 {
        match self {
            Sep::Has(f, _) => f.rank,
            Sep::Lacks(_) | Sep::LacksAnomaly(_) => 2,
        }
    }

    fn holds(&self, run: &[Feature]) -> bool {
        match self {
            Sep::Has(_, Some(t)) => t.holds(run),
            Sep::Has(f, None) => run.iter().any(|y| y.cond == f.cond),
            Sep::Lacks(n) => !run
                .iter()
                .any(|y| header_present_name(&y.cond).is_some_and(|m| m.eq_ignore_ascii_case(n))),
            Sep::LacksAnomaly(a) => !run
                .iter()
                .any(|y| matches!(&y.cond, ConditionSpec::Anomaly(b) if b == a)),
        }
    }

    fn cond(&self) -> ConditionSpec {
        match self {
            Sep::Has(f, _) => f.cond.clone(),
            Sep::LacksAnomaly(a) => ConditionSpec::Not(Box::new(ConditionSpec::Anomaly(a.clone()))),
            Sep::Lacks(n) => ConditionSpec::Not(Box::new(ConditionSpec::Header(HeaderCondSpec {
                name: ByteLit(n.clone()),
                name_case_sensitive: false,
                present: Some(true),
                value: None,
                occurrence: OccurrenceSpec::Any,
                count: None,
            }))),
        }
    }
}

/// Name of a header-presence feature.
fn header_present_name(c: &ConditionSpec) -> Option<&[u8]> {
    match c {
        ConditionSpec::Header(h) if h.present == Some(true) && h.value.is_none() => {
            Some(h.name.0.as_slice())
        }
        _ => None,
    }
}

/// Whether a feature compares with a value that contains a reference-specific value.
fn holds_reference_value(f: &Feature, ref_values: &[Vec<u8>]) -> bool {
    let value = match &f.cond {
        ConditionSpec::Header(h) => h.value.as_ref().and_then(|v| v.equals.as_ref()),
        ConditionSpec::Body(b) => b.content.as_ref().and_then(|v| v.equals.as_ref()),
        ConditionSpec::Field(f) => f.value.as_ref().and_then(|v| v.equals.as_ref()),
        _ => None,
    };
    value.is_some_and(|v| {
        ref_values
            .iter()
            .any(|n| crate::util::find(&v.0, n).is_some())
    })
}

/// Features of every run, per member of a route, without features that would put a
/// reference-specific value into a condition.
fn member_runs(
    r: &RouteOut,
    probes: &[ProbeIr<'_>],
    fields: &plan::FieldFacts,
    ref_values: &[Vec<u8>],
    head: bool,
) -> Vec<Vec<Vec<Feature>>> {
    r.members
        .iter()
        .map(|&(pi, k)| {
            probes.get(pi).map_or_else(Vec::new, |p| {
                p.runs
                    .iter()
                    .zip(&p.exchanges)
                    .filter_map(|(run, ex)| {
                        let e = ex.get(k)?;
                        let mut f = if head {
                            // The request as the engine offers it on its head (only when it
                            // announces a body: otherwise the head is not offered).
                            if !asks_before_body(&e.view) {
                                return None;
                            }
                            let mut h = e.clone();
                            h.view = head_view(&e.view);
                            plan::features(&h, run, fields, &p.meta.target.facts)
                        } else {
                            plan::features(e, run, fields, &p.meta.target.facts)
                        };
                        f.retain(|x| !holds_reference_value(x, ref_values));
                        Some(f)
                    })
                    .collect()
            })
        })
        .collect()
}

/// The request forms of the routes of one key: what each route answers at all, and the form of
/// every run (aligned with [`member_runs`]).
#[derive(Debug, Default)]
struct Formed {
    /// Per route; empty: any form.
    allowed: Vec<Vec<FormSpec>>,
    runs: Vec<Vec<Vec<Option<FormSpec>>>>,
    heads: Vec<Vec<Vec<Option<FormSpec>>>>,
}

impl Formed {
    /// Whether route `j` can be asked a request of form `f`.
    fn reaches(&self, j: usize, f: Option<&FormSpec>) -> bool {
        match (self.allowed.get(j), f) {
            (Some(allowed), Some(f)) if !allowed.is_empty() => allowed.contains(f),
            _ => true,
        }
    }

    /// The runs of `of` that route `j` can be asked.
    fn reachable<'a>(
        &'a self,
        j: usize,
        runs: &'a [Vec<Vec<Feature>>],
        forms: Option<&'a Vec<Vec<Option<FormSpec>>>>,
    ) -> impl Iterator<Item = &'a Vec<Feature>> {
        runs.iter().enumerate().flat_map(move |(m, member)| {
            member.iter().enumerate().filter_map(move |(r, run)| {
                let form = forms
                    .and_then(|f| f.get(m))
                    .and_then(|f| f.get(r))
                    .and_then(Option::as_ref);
                self.reaches(j, form).then_some(run)
            })
        })
    }
}

/// The requests route `j` must not take: every request of the other routes that is of a form
/// route `j` answers, and for a route that answers on the head (`before_body`), the heads of
/// the other routes' requests too (the runtime selects on the head first).
fn others_of<'a>(
    j: usize,
    among: &[usize],
    runs: &'a [Vec<Vec<Vec<Feature>>>],
    heads: &'a [Vec<Vec<Vec<Feature>>>],
    early: &[bool],
    formed: &'a Formed,
) -> Vec<&'a Vec<Feature>> {
    let mut out = Vec::new();
    for &o in among.iter().filter(|&&o| o != j) {
        out.extend(formed.reachable(j, &runs[o], formed.runs.get(o)));
        if early.get(j).copied().unwrap_or(false) && !early.get(o).copied().unwrap_or(false) {
            out.extend(formed.reachable(j, &heads[o], formed.heads.get(o)));
        }
    }
    out
}

/// The form of every run of every member, filtered like [`member_runs`].
fn member_forms(
    r: &RouteOut,
    probes: &[ProbeIr<'_>],
    cfg: &FormsConfig,
    head: bool,
) -> Vec<Vec<Option<FormSpec>>> {
    r.members
        .iter()
        .map(|&(pi, k)| {
            probes.get(pi).map_or_else(Vec::new, |p| {
                p.runs
                    .iter()
                    .zip(&p.exchanges)
                    .filter_map(|(_, ex)| {
                        let e = ex.get(k)?;
                        if head && !asks_before_body(&e.view) {
                            return None;
                        }
                        Some(forms::form_of(e, cfg))
                    })
                    .collect()
            })
        })
        .collect()
}

/// What a separator may be made of, from the most to the least telling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Terms {
    /// What the member's requests have.
    Present,
    /// Also what they lack and others have.
    PresentOrAbsent,
    /// Also how many header lines they hold, and the bytes of a body or of a form value
    /// ([`Feature::last_resort`]): these tell captured requests apart, but a server reads no
    /// such thing, so another client's request would fall to another route.
    Any,
}

/// A conjunction of separators that every run in `mine` satisfies and no run in `others` does;
/// `None` when no such conjunction exists within [`MAX_CONJUNCTION`] terms.
fn separate(mine: &[Vec<Feature>], others: &[&Vec<Feature>], terms: Terms) -> Option<Vec<Sep>> {
    let first = mine.first()?;
    let mut cands: Vec<Sep> = first
        .iter()
        .filter(|f| {
            terms == Terms::Any
                || !f.last_resort && !matches!(f.cond, ConditionSpec::HeaderCount(_))
        })
        .filter(|f| mine.iter().all(|r| r.iter().any(|y| y.cond == f.cond)))
        .filter_map(|f| {
            let test = ValueTest::of(f).ok()?;
            let sep = Sep::Has(Box::new(f.clone()), test.map(Box::new));
            // A value test must accept every request of the member it is made from.
            mine.iter().all(|r| sep.holds(r)).then_some(sep)
        })
        .collect();
    let mut lacks: Vec<Vec<u8>> = Vec::new();
    let mut lacks_anomaly: Vec<String> = Vec::new();
    for o in others {
        for f in o.iter() {
            if let Some(n) = header_present_name(&f.cond) {
                let n = n.to_ascii_lowercase();
                if !lacks.contains(&n) && mine.iter().all(|r| Sep::Lacks(n.clone()).holds(r)) {
                    lacks.push(n);
                }
            }
            if let ConditionSpec::Anomaly(a) = &f.cond
                && !lacks_anomaly.contains(a)
                && mine.iter().all(|r| Sep::LacksAnomaly(a.clone()).holds(r))
            {
                lacks_anomaly.push(a.clone());
            }
        }
    }
    if terms != Terms::Present {
        cands.extend(lacks.into_iter().map(Sep::Lacks));
        cands.extend(lacks_anomaly.into_iter().map(Sep::LacksAnomaly));
    }
    let mut left: Vec<&Vec<Feature>> = others.to_vec();
    let mut chosen: Vec<Sep> = Vec::new();
    while !left.is_empty() {
        if chosen.len() >= MAX_CONJUNCTION {
            return None;
        }
        let (excluded, _, i) = cands
            .iter()
            .enumerate()
            .map(|(i, c)| {
                (
                    left.iter().filter(|r| !c.holds(r)).count(),
                    std::cmp::Reverse(c.rank()),
                    std::cmp::Reverse(i),
                )
            })
            .max()?;
        if excluded == 0 {
            return None;
        }
        let c = cands.remove(i.0);
        left.retain(|r| c.holds(r));
        chosen.push(c);
    }
    Some(chosen)
}

fn conjunction(mut seps: Vec<Sep>) -> Option<ConditionSpec> {
    match seps.len() {
        0 => None,
        1 => seps.pop().map(|s| s.cond()),
        _ => Some(ConditionSpec::All(seps.iter().map(Sep::cond).collect())),
    }
}

fn add_condition(when: &mut Option<ConditionSpec>, cond: ConditionSpec) {
    *when = Some(match when.take() {
        None => cond,
        Some(ConditionSpec::All(mut v)) => {
            v.push(cond);
            ConditionSpec::All(v)
        }
        Some(other) => ConditionSpec::All(vec![other, cond]),
    });
}

/// The first route of `remaining` (positions into `runs`) whose every member separates from all
/// other remaining routes, with its condition (`None`: no condition needed).
#[cfg(test)]
fn pick(
    remaining: &[usize],
    runs: &[Vec<Vec<Vec<Feature>>>],
) -> Option<(usize, usize, Option<ConditionSpec>)> {
    pick_with(remaining, runs, &[], &[], &Formed::default())
}

/// [`pick`] with the head features of every route's requests and which routes answer on the
/// head (see [`others_of`]).
fn pick_with(
    remaining: &[usize],
    runs: &[Vec<Vec<Vec<Feature>>>],
    heads: &[Vec<Vec<Vec<Feature>>>],
    early: &[bool],
    formed: &Formed,
) -> Option<(usize, usize, Option<ConditionSpec>)> {
    [Terms::Present, Terms::PresentOrAbsent, Terms::Any]
        .into_iter()
        .find_map(|terms| pick_by(remaining, runs, heads, early, formed, terms))
}

/// [`pick_with`] with separators made of `terms` only.
fn pick_by(
    remaining: &[usize],
    runs: &[Vec<Vec<Vec<Feature>>>],
    heads: &[Vec<Vec<Vec<Feature>>>],
    early: &[bool],
    formed: &Formed,
    terms: Terms,
) -> Option<(usize, usize, Option<ConditionSpec>)> {
    'routes: for (pos, &j) in remaining.iter().enumerate() {
        let others = others_of(j, remaining, runs, heads, early, formed);
        let mut alts: Vec<ConditionSpec> = Vec::new();
        for m in runs[j].iter().filter(|m| !m.is_empty()) {
            let Some(seps) = separate(m, &others, terms) else {
                continue 'routes;
            };
            if let Some(c) = conjunction(seps)
                && !alts.contains(&c)
            {
                alts.push(c);
            }
        }
        let cond = match alts.len() {
            0 => None,
            1 => alts.pop(),
            _ => Some(ConditionSpec::Any(alts)),
        };
        return Some((pos, j, cond));
    }
    None
}

/// Routes that answered the request before a route's members (`None`: first request).
type Preds = BTreeSet<Option<usize>>;

/// For each route of `rest`, the routes that answered the previous request of the connection
/// in its members (`None`: first request); `Some` only when those sets are pairwise disjoint.
fn history(
    rest: &[usize],
    routes: &[RouteOut],
    cand_route: &HashMap<(usize, usize), usize>,
) -> Option<Vec<Preds>> {
    let preds: Vec<Preds> = rest
        .iter()
        .map(|&i| {
            let mut s = BTreeSet::new();
            for &(pi, k) in &routes.get(i)?.members {
                if k == 0 {
                    s.insert(None);
                } else {
                    s.insert(Some(*cand_route.get(&(pi, k - 1))?));
                }
            }
            Some(s)
        })
        .collect::<Option<_>>()?;
    let disjoint = (0..preds.len())
        .all(|a| (0..preds.len()).all(|b| a == b || preds[a].is_disjoint(&preds[b])));
    disjoint.then_some(preds)
}

/// Positions in the connection (1 for the first request) of each route's members, when the
/// routes' sets are pairwise disjoint: the request count then tells them apart.
fn by_count(rest: &[usize], routes: &[RouteOut]) -> Option<Vec<BTreeSet<i64>>> {
    let sets: Vec<BTreeSet<i64>> = rest
        .iter()
        .map(|&i| {
            routes.get(i).map(|r| {
                r.members
                    .iter()
                    .map(|&(_, k)| i64::try_from(k).unwrap_or(i64::MAX - 1).saturating_add(1))
                    .collect()
            })
        })
        .collect::<Option<_>>()?;
    let disjoint =
        (0..sets.len()).all(|a| (0..sets.len()).all(|b| a == b || sets[a].is_disjoint(&sets[b])));
    disjoint.then_some(sets)
}

/// A request-count condition holding exactly for `counts` (contiguous runs become ranges).
fn count_condition(counts: &BTreeSet<i64>) -> Option<ConditionSpec> {
    let mut ranges: Vec<(i64, i64)> = Vec::new();
    for &n in counts {
        match ranges.last_mut() {
            Some((_, hi)) if hi.checked_add(1) == Some(n) => *hi = n,
            _ => ranges.push((n, n)),
        }
    }
    let mut conds: Vec<ConditionSpec> = ranges
        .into_iter()
        .map(|(lo, hi)| {
            ConditionSpec::RequestCount(RequestCountSpec {
                scope: CountScopeSpec::Session,
                min: Some(lo),
                max: Some(hi),
            })
        })
        .collect();
    match conds.len() {
        0 => None,
        1 => conds.pop(),
        _ => Some(ConditionSpec::Any(conds)),
    }
}

/// Text of a set of request positions for reports.
fn counts_text(counts: &BTreeSet<i64>) -> String {
    let v: Vec<String> = counts.iter().map(i64::to_string).collect();
    v.join(", ")
}

/// Routes of one key that no request feature, position or history tells apart.
#[derive(Clone, Debug)]
pub(crate) struct Conflict {
    /// The route left out of the decision list.
    pub route: usize,
    /// A route it cannot be told from, when known.
    pub twin: Option<usize>,
    /// Positions in the route's members of those that cannot be told from the routes left;
    /// the route's other members compile once these are removed.
    pub members: Vec<usize>,
    pub reason: String,
}

/// Orders and conditions the routes of each shared key. Returns the routes that cannot be
/// told apart (with the route they cannot be told from, when known) and the reason.
pub(crate) fn discriminate(
    routes: &mut [RouteOut],
    probes: &[ProbeIr<'_>],
    cand_route: &HashMap<(usize, usize), usize>,
    forms_cfg: &FormsConfig,
    ref_values: &[Vec<u8>],
    flow_states: &mut BTreeMap<String, Vec<String>>,
    report: &mut Vec<FlowReport>,
) -> Vec<Conflict> {
    let mut conflicts = Vec::new();
    let fields = plan::field_facts(probes);
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, r) in routes.iter().enumerate() {
        groups.entry(r.key.clone()).or_default().push(i);
    }
    for idxs in groups.values().filter(|g| g.len() > 1) {
        let runs: Vec<Vec<Vec<Vec<Feature>>>> = idxs
            .iter()
            .map(|&i| member_runs(&routes[i], probes, &fields, ref_values, false))
            .collect();
        let heads: Vec<Vec<Vec<Vec<Feature>>>> = idxs
            .iter()
            .map(|&i| member_runs(&routes[i], probes, &fields, ref_values, true))
            .collect();
        let early: Vec<bool> = idxs
            .iter()
            .map(|&i| routes[i].spec.before_body.is_some())
            .collect();
        let formed = Formed {
            allowed: idxs.iter().map(|&i| routes[i].spec.forms.clone()).collect(),
            runs: idxs
                .iter()
                .map(|&i| member_forms(&routes[i], probes, forms_cfg, false))
                .collect(),
            heads: idxs
                .iter()
                .map(|&i| member_forms(&routes[i], probes, forms_cfg, true))
                .collect(),
        };
        // Positions in `idxs`; routes with fewer runs are tried first, so the broadest route
        // tends to be left as the default.
        let mut remaining: Vec<usize> = (0..idxs.len()).collect();
        remaining.sort_by_key(|&j| {
            (
                runs[j].iter().map(Vec::len).sum::<usize>(),
                routes[idxs[j]].spec.id.clone(),
            )
        });
        let mut order: Vec<(usize, Option<ConditionSpec>)> = Vec::new();
        let mut by_history: Option<(Vec<usize>, Vec<Preds>)> = None;
        let mut by_position: Option<(Vec<usize>, Vec<BTreeSet<i64>>)> = None;
        loop {
            while remaining.len() > 1 {
                match pick_with(&remaining, &runs, &heads, &early, &formed) {
                    Some((pos, j, cond)) => {
                        remaining.remove(pos);
                        order.push((j, cond));
                    }
                    None => break,
                }
            }
            if remaining.len() <= 1 {
                break;
            }
            // Request features cannot separate what is left: the request's position in its
            // connection may, else connection history.
            let rest: Vec<usize> = remaining.iter().map(|&j| idxs[j]).collect();
            if let Some(counts) = by_count(&rest, routes) {
                by_position = Some((rest, counts));
                remaining.clear();
                break;
            }
            if let Some(preds) = history(&rest, routes, cand_route) {
                by_history = Some((rest, preds));
                remaining.clear();
                break;
            }
            // Otherwise one is dropped (its probes are reported) and the others are separated
            // again: the smallest that has a true twin (a route it cannot be told from, nor
            // that route from it), else the smallest; the twin is reported with it.
            let inseparable = |a: usize, b: usize| {
                let others = others_of(a, &[a, b], &runs, &heads, &early, &formed);
                runs[a]
                    .iter()
                    .filter(|m| !m.is_empty())
                    .any(|m| separate(m, &others, Terms::Any).is_none())
            };
            let mut by_size: Vec<usize> = (0..remaining.len()).collect();
            by_size.sort_by_key(|&p| {
                let j = remaining[p];
                (
                    runs[j].iter().map(Vec::len).sum::<usize>(),
                    routes[idxs[j]].spec.id.clone(),
                )
            });
            let mutual = by_size.iter().find_map(|&p| {
                let v = remaining[p];
                remaining
                    .iter()
                    .copied()
                    .find(|&o| o != v && inseparable(v, o) && inseparable(o, v))
                    .map(|o| (p, o))
            });
            let (vpos, twin) = match mutual {
                Some((p, o)) => (p, Some(o)),
                None => {
                    let Some(&p) = by_size.first() else {
                        break;
                    };
                    let v = remaining[p];
                    let o = remaining
                        .iter()
                        .copied()
                        .find(|&o| o != v && inseparable(v, o));
                    (p, o)
                }
            };
            let victim = remaining.remove(vpos);
            // Only the members that no feature tells from what is left fail; the route's
            // other members are compiled again without them.
            let left = others_of(victim, &remaining, &runs, &heads, &early, &formed);
            let mut failing: Vec<usize> = runs[victim]
                .iter()
                .enumerate()
                .filter(|(_, m)| !m.is_empty() && separate(m, &left, Terms::Any).is_none())
                .map(|(mi, _)| mi)
                .collect();
            if failing.is_empty() {
                failing = (0..routes[idxs[victim]].members.len()).collect();
            }
            let with = twin.map_or_else(String::new, |o| {
                let r = &routes[idxs[o]];
                let member = r
                    .members
                    .first()
                    .and_then(|&(pi, k)| probes.get(pi).map(|p| format!("{}#{k}", p.model.probe)))
                    .unwrap_or_default();
                format!(" (as route {} answering {member})", r.spec.id)
            });
            conflicts.push(Conflict {
                route: idxs[victim],
                twin: twin.map(|o| idxs[o]),
                members: failing,
                reason: format!("identical requests are answered differently{with} and neither a request feature nor the previous request of the connection explains it (request values that hold a reference-specific value are not usable: a condition cannot compare with a fact)"),
            });
        }
        if remaining.len() == 1 {
            order.extend(remaining.drain(..).map(|j| (j, None)));
        }
        let n = order.len();
        for (pos, (j, cond)) in order.into_iter().enumerate() {
            let r = &mut routes[idxs[j]];
            r.spec.priority = i32::try_from(n - pos).unwrap_or(i32::MAX);
            if let Some(c) = cond {
                add_condition(&mut r.spec.when, c);
            }
        }
        if let Some((rest, counts)) = by_position {
            for (i, c) in rest.into_iter().zip(counts) {
                let Some(cond) = count_condition(&c) else {
                    continue;
                };
                let r = &mut routes[i];
                add_condition(&mut r.spec.when, cond);
                report.push(FlowReport {
                    kind: "request-count".into(),
                    detail: format!(
                        "route {} answers request {} of a connection only",
                        r.spec.id,
                        counts_text(&c)
                    ),
                });
            }
        }
        let Some((rest, preds)) = by_history else {
            continue;
        };
        for (i, ps) in rest.into_iter().zip(preds) {
            let mut states = Vec::new();
            for p in ps {
                let st = match p {
                    None => "start".to_owned(),
                    Some(r) => flow_name("after-", &routes[r].spec.id),
                };
                if let Some(r) = p {
                    flow_states
                        .entry(routes[r].spec.id.clone())
                        .or_default()
                        .push(st.clone());
                }
                states.push(st);
            }
            let r = &mut routes[i];
            add_condition(
                &mut r.spec.when,
                ConditionSpec::FlowState(FlowStateCondSpec {
                    flow: SESSION_FLOW.into(),
                    in_states: states.clone(),
                }),
            );
            report.push(FlowReport {
                kind: "history".into(),
                detail: format!(
                    "route {} answers only in state {}",
                    r.spec.id,
                    states.join(" or ")
                ),
            });
        }
    }
    conflicts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn present(name: &str) -> Feature {
        Feature {
            cond: ConditionSpec::Header(HeaderCondSpec {
                name: ByteLit(name.as_bytes().to_vec()),
                name_case_sensitive: false,
                present: Some(true),
                value: None,
                occurrence: OccurrenceSpec::Any,
                count: None,
            }),
            rank: 2,
            label: format!("header {name}"),
            header_value: Some(Vec::new()),
            last_resort: false,
        }
    }

    fn count(n: i64) -> Feature {
        Feature {
            cond: ConditionSpec::HeaderCount(rsh_profile::spec::RangeSpec {
                min: Some(n),
                max: Some(n),
            }),
            rank: 5,
            label: format!("{n} header lines"),
            header_value: None,
            last_resort: false,
        }
    }

    #[test]
    fn a_missing_header_separates() {
        // Mine: Host only. Others: Host + If-Modified-Since.
        let mine = vec![vec![present("Host"), count(1)]];
        let other = vec![present("Host"), present("If-Modified-Since"), count(2)];
        let seps = separate(&mine, &[&other], Terms::Any).expect("separable");
        assert_eq!(seps.len(), 1);
        // Header presence (rank 2) beats header count (rank 5).
        assert!(matches!(&seps[0], Sep::Lacks(n) if n == b"if-modified-since"));
    }

    fn host(value: &[u8]) -> Feature {
        Feature {
            header_value: Some(value.to_vec()),
            ..present("Host")
        }
    }

    fn host_pattern(re: &str) -> Feature {
        Feature {
            cond: ConditionSpec::Header(HeaderCondSpec {
                name: ByteLit(b"Host".to_vec()),
                name_case_sensitive: false,
                present: None,
                value: Some(rsh_profile::spec::BytesMatchSpec {
                    regex: Some(re.to_owned()),
                    ..Default::default()
                }),
                occurrence: OccurrenceSpec::First,
                count: None,
            }),
            rank: 3,
            label: format!("header Host ~ {re}"),
            header_value: None,
            last_resort: false,
        }
    }

    #[test]
    fn a_pattern_is_evaluated_on_the_other_requests_value() {
        // Mine: `Host: <addr>:<port>`, its pattern `^.*:.*$`. Other: `Host: <host>:abc`, whose
        // own pattern differs but whose value the first pattern accepts: not separated by it.
        let mine = vec![vec![
            host(b"10.0.0.1:8080"),
            host_pattern("(?-u)^.*\\x3A.*$"),
            count(1),
        ]];
        let other = vec![
            host(b"www.example.test:abc"),
            host_pattern("(?-u)^.*\\x3Aabc$"),
            count(1),
        ];
        assert!(separate(&mine, &[&other], Terms::Any).is_none());
        // The other way round, the other's pattern rejects my value: it separates.
        let seps =
            separate(std::slice::from_ref(&other), &[&mine[0]], Terms::Any).expect("separable");
        assert!(matches!(&seps[0], Sep::Has(f, Some(_)) if f.label.contains("abc")));
        // A value of another request without a Host header never satisfies a Host pattern.
        let bare = vec![count(1)];
        assert!(separate(&mine, &[&bare], Terms::Any).is_some());
    }

    #[test]
    fn a_missing_anomaly_separates() {
        // Mine: a lone request. Other: the same request, pipelined.
        let anomaly = |a: &str| Feature {
            cond: ConditionSpec::Anomaly(a.to_owned()),
            rank: 1,
            label: format!("anomaly {a}"),
            header_value: None,
            last_resort: false,
        };
        let mine = vec![vec![present("Host"), count(1)]];
        let other = vec![present("Host"), anomaly("pipelined-data"), count(1)];
        let seps = separate(&mine, &[&other], Terms::Any).expect("separable");
        assert!(matches!(&seps[0], Sep::LacksAnomaly(a) if a == "pipelined-data"));
        assert!(matches!(
            seps[0].cond(),
            ConditionSpec::Not(c) if matches!(*c, ConditionSpec::Anomaly(ref a) if a == "pipelined-data")
        ));
    }

    #[test]
    fn identical_requests_do_not_separate() {
        let mine = vec![vec![present("Host"), count(1)]];
        let other = vec![present("Host"), count(1)];
        assert!(separate(&mine, &[&other], Terms::Any).is_none());
    }

    #[test]
    fn features_must_hold_in_every_run_of_the_member() {
        // `X-A` only in one of my runs: not usable; the count is.
        let mine = vec![
            vec![present("Host"), present("X-A"), count(2)],
            vec![present("Host"), present("X-B"), count(2)],
        ];
        let other = vec![present("Host"), present("X-A"), count(3)];
        let seps = separate(&mine, &[&other], Terms::Any).expect("separable");
        assert!(
            seps.iter()
                .all(|s| !matches!(s, Sep::Has(f, _) if f.label == "header X-A"))
        );
        assert!(seps.iter().all(|s| mine.iter().all(|r| s.holds(r))));
        assert!(!seps.iter().all(|s| s.holds(&other)));
    }

    #[test]
    fn the_plainest_request_stays_the_default() {
        // Route 0, tried first: a plain request. Route 1: the same with one more header.
        // Route 0 could be told apart by what it lacks or by its two header lines, but then
        // any request with another header would get route 1's answer.
        let runs = vec![
            vec![vec![vec![present("Host"), count(1)]]],
            vec![vec![vec![
                present("Host"),
                present("If-Modified-Since"),
                count(2),
            ]]],
        ];
        let (_, j, cond) = pick(&[0, 1], &runs).expect("a separable route");
        assert_eq!(j, 1);
        assert!(
            matches!(&cond, Some(ConditionSpec::Header(h)) if h.name.0 == b"If-Modified-Since"),
            "{cond:?}"
        );
    }

    #[test]
    fn the_decision_list_puts_the_separable_route_first() {
        // Route 0: requests with If-None-Match; route 1: plain requests (the default).
        let runs = vec![
            vec![vec![vec![
                present("Host"),
                present("If-None-Match"),
                count(2),
            ]]],
            vec![
                vec![vec![present("Host"), count(1)]],
                vec![vec![present("Host"), present("Accept"), count(2)]],
            ],
        ];
        let (pos, j, cond) = pick(&[0, 1], &runs).expect("a separable route");
        assert_eq!((pos, j), (0, 0));
        assert!(matches!(cond, Some(ConditionSpec::Header(_))), "{cond:?}");
        // Two routes with identical requests: nothing can be put first.
        let same = vec![
            vec![vec![vec![present("Host"), count(1)]]],
            vec![vec![vec![present("Host"), count(1)]]],
        ];
        assert!(pick(&[0, 1], &same).is_none());
    }
}
