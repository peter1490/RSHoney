//! The compiled rule set: one shared literal prefilter per view, then per-rule verification.
//!
//! Every signature (and every step of a multi-step signature, and every tool indicator) is a
//! *unit*: one compiled condition. At compile time each unit's condition yields, when
//! possible, a set of literals at least one of which must occur in a given view for the
//! condition to hold. Those literals go into one Aho-Corasick automaton per view (ASCII
//! case-insensitive, an over-approximation that never loses a match). At match time only
//! the views that carry literals are computed eagerly; units whose literals were seen, and
//! units without literals, are verified against the full condition.

use std::collections::{BTreeSet, HashMap};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};

use crate::condition::{CNode, EvalCtx, ViewInterner, ViewKey, compile};
use crate::error::RuleError;
use crate::field::{Field, Parsed};
use crate::library::{Library, SequenceSpec, TimingSpec};
use crate::limits::Limits;
use crate::observation::Observation;

/// Who a rule belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Owner {
    Signature(u32),
    ToolIndicator { tool: u32, indicator: u32 },
}

#[derive(Debug)]
pub(crate) struct Unit {
    pub rule: u32,
    pub step: u16,
    pub protocol: Option<String>,
    pub node: CNode,
}

#[derive(Debug)]
pub(crate) enum RuleBody {
    Single,
    Sequence {
        ordered: bool,
        within_ms: Option<u64>,
        units: Vec<u32>,
        step_names: Vec<String>,
    },
    Timing(TimingSpec),
}

#[derive(Debug)]
pub(crate) struct Rule {
    pub owner: Owner,
    pub body: RuleBody,
}

struct ViewPrefilter {
    view: u32,
    ac: AhoCorasick,
    pattern_units: Vec<Vec<u32>>,
}

/// Counts describing a compiled matcher.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MatcherStats {
    /// Compiled conditions (signatures, sequence steps, tool indicators).
    pub units: usize,
    /// Units reachable through the literal prefilter.
    pub prefiltered_units: usize,
    /// Units verified on every observation of their protocol.
    pub unfiltered_units: usize,
    /// Distinct field-and-transform views.
    pub views: usize,
    /// Views with a prefilter automaton.
    pub prefilter_views: usize,
    /// Distinct prefilter literals.
    pub literals: usize,
}

pub(crate) struct Matcher {
    pub views: Vec<ViewKey>,
    pub units: Vec<Unit>,
    pub rules: Vec<Rule>,
    prefilters: Vec<ViewPrefilter>,
    always: Vec<u32>,
    param_names: BTreeSet<Vec<u8>>,
    stats: MatcherStats,
}

impl std::fmt::Debug for Matcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Matcher")
            .field("stats", &self.stats)
            .finish()
    }
}

struct Builder<'l> {
    limits: &'l Limits,
    views: ViewInterner,
    units: Vec<Unit>,
    rules: Vec<Rule>,
    literals: HashMap<u32, HashMap<Vec<u8>, Vec<u32>>>,
    always: Vec<u32>,
}

impl Builder<'_> {
    fn add_unit(
        &mut self,
        rule: u32,
        step: u16,
        protocol: Option<String>,
        cond: &crate::condition::Condition,
        path: &str,
    ) -> Result<u32, (String, String)> {
        let (node, anchors) = compile(&cond.node, &mut self.views, self.limits, path)?;
        let id = u32::try_from(self.units.len()).unwrap_or(u32::MAX);
        match anchors {
            Some(a) if !a.is_empty() => {
                for (view, lit) in a {
                    let lower = lit.to_ascii_lowercase();
                    let list = self
                        .literals
                        .entry(view)
                        .or_default()
                        .entry(lower)
                        .or_default();
                    if list.last() != Some(&id) {
                        list.push(id);
                    }
                }
            }
            _ => self.always.push(id),
        }
        self.units.push(Unit {
            rule,
            step,
            protocol: protocol.map(|p| p.to_ascii_lowercase()),
            node,
        });
        Ok(id)
    }

    fn add_sequence(
        &mut self,
        rule: u32,
        protocol: &Option<String>,
        seq: &SequenceSpec,
        path: &str,
    ) -> Result<RuleBody, (String, String)> {
        let mut units = Vec::with_capacity(seq.steps.len());
        let mut names = Vec::with_capacity(seq.steps.len());
        for (i, step) in seq.steps.iter().enumerate() {
            let p = format!("{path}.steps[{i}].when");
            let step_no = u16::try_from(i).unwrap_or(u16::MAX);
            units.push(self.add_unit(rule, step_no, protocol.clone(), &step.when, &p)?);
            names.push(step.id.clone());
        }
        Ok(RuleBody::Sequence {
            ordered: seq.ordered,
            within_ms: seq.within_ms,
            units,
            step_names: names,
        })
    }
}

impl Matcher {
    /// Compiles every enabled signature and every tool indicator of a library.
    pub(crate) fn compile(library: &Library, limits: &Limits) -> Result<Matcher, RuleError> {
        let mut b = Builder {
            limits,
            views: ViewInterner::default(),
            units: Vec::new(),
            rules: Vec::new(),
            literals: HashMap::new(),
            always: Vec::new(),
        };
        for (si, sig) in library.signatures.iter().enumerate() {
            let s = &sig.spec;
            if !s.enabled {
                continue;
            }
            let rule = u32::try_from(b.rules.len()).unwrap_or(u32::MAX);
            let fail = |(p, m): (String, String)| {
                RuleError::new(&sig.origin, m).with_rule(&s.id).with_path(p)
            };
            let body = if let Some(w) = &s.when {
                b.add_unit(rule, 0, s.protocol.clone(), w, "when")
                    .map_err(fail)?;
                RuleBody::Single
            } else if let Some(seq) = &s.sequence {
                b.add_sequence(rule, &s.protocol, seq, "sequence")
                    .map_err(fail)?
            } else {
                continue;
            };
            b.rules.push(Rule {
                owner: Owner::Signature(u32::try_from(si).unwrap_or(u32::MAX)),
                body,
            });
        }
        for (ti, tool) in library.tools.iter().enumerate() {
            let t = &tool.spec;
            for (ii, ind) in t.indicators.iter().enumerate() {
                let rule = u32::try_from(b.rules.len()).unwrap_or(u32::MAX);
                let at = format!("indicators[{ii}]");
                let fail = |(p, m): (String, String)| {
                    RuleError::new(&tool.origin, m)
                        .with_rule(&t.id)
                        .with_path(p)
                };
                let body = if let Some(w) = &ind.when {
                    b.add_unit(rule, 0, ind.protocol.clone(), w, &format!("{at}.when"))
                        .map_err(fail)?;
                    RuleBody::Single
                } else if let Some(seq) = &ind.sequence {
                    b.add_sequence(rule, &ind.protocol, seq, &format!("{at}.sequence"))
                        .map_err(fail)?
                } else if let Some(tm) = &ind.timing {
                    RuleBody::Timing(tm.clone())
                } else {
                    continue;
                };
                b.rules.push(Rule {
                    owner: Owner::ToolIndicator {
                        tool: u32::try_from(ti).unwrap_or(u32::MAX),
                        indicator: u32::try_from(ii).unwrap_or(u32::MAX),
                    },
                    body,
                });
            }
        }
        let mut prefilters = Vec::new();
        let mut literal_count = 0usize;
        let mut views_sorted: Vec<_> = b.literals.into_iter().collect();
        views_sorted.sort_by_key(|(v, _)| *v);
        for (view, lits) in views_sorted {
            let mut lits: Vec<(Vec<u8>, Vec<u32>)> = lits.into_iter().collect();
            lits.sort();
            literal_count += lits.len();
            let patterns: Vec<&[u8]> = lits.iter().map(|(l, _)| l.as_slice()).collect();
            let ac = AhoCorasickBuilder::new()
                .match_kind(MatchKind::Standard)
                .ascii_case_insensitive(true)
                .build(&patterns)
                .map_err(|e| RuleError::new("library", format!("prefilter build failed: {e}")))?;
            let pattern_units: Vec<Vec<u32>> = lits.into_iter().map(|(_, u)| u).collect();
            prefilters.push(ViewPrefilter {
                view,
                ac,
                pattern_units,
            });
        }
        let stats = MatcherStats {
            units: b.units.len(),
            prefiltered_units: b.units.len().saturating_sub(b.always.len()),
            unfiltered_units: b.always.len(),
            views: b.views.views.len(),
            prefilter_views: prefilters.len(),
            literals: literal_count,
        };
        Ok(Matcher {
            param_names: b
                .views
                .views
                .iter()
                .filter_map(|v| match &v.field {
                    Field::HttpParam(name) => Some(name.as_bytes().to_vec()),
                    _ => None,
                })
                .collect(),
            views: b.views.views,
            units: b.units,
            rules: b.rules,
            prefilters,
            always: b.always,
            stats,
        })
    }

    /// The parameter names that conditions ask for.
    pub(crate) fn param_names(&self) -> &BTreeSet<Vec<u8>> {
        &self.param_names
    }

    pub(crate) fn stats(&self) -> MatcherStats {
        self.stats.clone()
    }

    /// Units whose condition holds on the observation, in ascending order.
    pub(crate) fn matched_units(
        &self,
        obs: &Observation,
        limits: &Limits,
        params: Option<Parsed>,
    ) -> Vec<u32> {
        let mut ctx = EvalCtx::new(obs, &self.views, limits, params);
        let mut is_candidate = vec![false; self.units.len()];
        for pf in &self.prefilters {
            let mut seen = vec![false; pf.pattern_units.len()];
            let vals = ctx.values(pf.view);
            for v in vals {
                let bytes = v.bytes();
                for m in pf.ac.find_overlapping_iter(bytes.as_ref()) {
                    let p = m.pattern().as_usize();
                    if let Some(flag) = seen.get_mut(p)
                        && !*flag
                    {
                        *flag = true;
                        for u in pf.pattern_units.get(p).map(Vec::as_slice).unwrap_or(&[]) {
                            if let Some(c) = is_candidate.get_mut(*u as usize) {
                                *c = true;
                            }
                        }
                    }
                }
            }
        }
        for u in &self.always {
            if let Some(c) = is_candidate.get_mut(*u as usize) {
                *c = true;
            }
        }
        let proto = obs.protocol.to_ascii_lowercase();
        let mut out = Vec::new();
        for (i, cand) in is_candidate.iter().enumerate() {
            if !cand {
                continue;
            }
            let Some(unit) = self.units.get(i) else {
                continue;
            };
            if unit.protocol.as_ref().is_some_and(|p| *p != proto) {
                continue;
            }
            if unit.node.eval(&mut ctx) {
                out.push(u32::try_from(i).unwrap_or(u32::MAX));
            }
        }
        out
    }
}
