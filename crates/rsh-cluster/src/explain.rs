//! Explanations: why two sources are (or are not) in the same actor, and what holds an actor
//! together, as structured data plus a short plain-text account.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use serde::{Deserialize, Serialize};

use crate::actors::LineageRecord;
use crate::engine::Clusterer;
use crate::evidence::{EvidenceClass, EvidenceKind};
use crate::ids::{ActorId, OpId, SourceId, Timestamp, ValueDigest};
use crate::link::{
    ContribKey, Contribution, ContributionDetail, EvidenceRef, LinkScore, PairKey, TokenRelation,
    score_link, shared_evidence,
};

/// One evidence pair, scored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ContributionView {
    /// Kind.
    pub kind: EvidenceKind,
    /// Class.
    pub class: EvidenceClass,
    /// Printable value (or a description for behaviour).
    pub value: String,
    /// Value digest.
    pub digest: ValueDigest,
    /// Effective strength.
    pub strength: f64,
    /// Sources carrying the value (population used for the discount).
    pub population: u32,
    /// Discount factor applied.
    pub factor: f64,
    /// Rejected by an analyst.
    pub rejected: bool,
    /// Plain-text detail.
    pub detail: String,
    /// Where source `a` showed it.
    pub a: EvidenceRef,
    /// Where source `b` showed it.
    pub b: EvidenceRef,
    /// When both had it.
    pub first_seen: Timestamp,
    /// Last seen on either side.
    pub last_seen: Timestamp,
}

/// Strength of one class within a link.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClassStrength {
    /// Class.
    pub class: EvidenceClass,
    /// Strength after its cap.
    pub strength: f64,
}

/// A link, scored against current populations.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinkView {
    /// Smaller source.
    pub a: SourceId,
    /// Larger source.
    pub b: SourceId,
    /// Stored (otherwise computed on the fly for the explanation).
    pub stored: bool,
    /// Combined strength.
    pub strength: f64,
    /// May join its sources.
    pub eligible: bool,
    /// Near-certain.
    pub transitive: bool,
    /// Per-class strengths.
    pub classes: Vec<ClassStrength>,
    /// Evidence pairs, strongest first.
    pub contributions: Vec<ContributionView>,
    /// Earliest evidence.
    pub first_seen: Option<Timestamp>,
    /// Latest evidence.
    pub last_seen: Option<Timestamp>,
    /// When it first became eligible.
    pub established_at: Option<Timestamp>,
    /// Analyst operations on this pair.
    pub analyst_ops: Vec<OpId>,
    /// Configuration revision used to score it.
    pub config_revision: String,
}

/// A reference to an analyst operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpRef {
    /// Operation.
    pub op: OpId,
    /// Action name.
    pub action: String,
    /// Author.
    pub author: String,
    /// Reason.
    pub reason: String,
    /// When.
    pub at: Timestamp,
}

/// How one step of a path holds.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "via", rename_all = "snake_case")]
pub enum StepVia {
    /// Automatic evidence.
    Link {
        /// The link.
        link: Box<LinkView>,
    },
    /// An analyst constraint (pin, confirm, merge).
    Analyst {
        /// The operation.
        op: OpRef,
    },
}

/// One step of an evidence path.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PathStep {
    /// From.
    pub from: SourceId,
    /// To.
    pub to: SourceId,
    /// How.
    #[serde(flatten)]
    pub via: StepVia,
}

/// Verdict on a pair of sources.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum PairVerdict {
    /// Same actor (see `path`).
    SameActor,
    /// One of the sources is unknown.
    UnknownSource,
    /// An analyst keeps them apart.
    KeptApart {
        /// The operation.
        op: OpId,
    },
    /// They share nothing.
    NoSharedEvidence,
    /// All their shared evidence was rejected by an analyst.
    Rejected,
    /// The link is weaker than the join threshold.
    BelowJoinThreshold,
    /// The link is strong enough but made only of evidence that is never sufficient alone.
    NotSufficientAlone,
    /// The link is eligible but their actors are not cohesive enough to merge.
    InsufficientCohesion,
    /// Merging would exceed the review limit.
    ReviewLimit,
}

/// Why two sources are or are not joined.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PairExplanation {
    /// First source.
    pub a: SourceId,
    /// Second source.
    pub b: SourceId,
    /// Actor of `a`.
    pub actor_a: Option<ActorId>,
    /// Actor of `b`.
    pub actor_b: Option<ActorId>,
    /// Verdict.
    pub verdict: PairVerdict,
    /// Their direct link (stored or computed now), if they share anything.
    pub direct: Option<LinkView>,
    /// Strongest evidence path from `a` to `b` inside their actor.
    pub path: Vec<PathStep>,
    /// Plain-text account.
    pub text: String,
}

/// How cohesive an actor is.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Cohesion {
    /// Sources.
    pub size: usize,
    /// Average link strength over all pairs (missing links count 0, analyst pins 1).
    pub average_linkage: f64,
    /// Share of pairs joined by an eligible link or a pin.
    pub linked_pair_fraction: f64,
    /// Member with the lowest average link to the others.
    pub weakest_member: Option<SourceId>,
    /// Its average link.
    pub weakest_average: Option<f64>,
}

/// What holds an actor together.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActorExplanation {
    /// The actor.
    pub actor: ActorId,
    /// Analyst-given name.
    pub name: Option<String>,
    /// Its sources.
    pub sources: Vec<SourceId>,
    /// Cohesion.
    pub cohesion: Cohesion,
    /// Strongest spanning tree of its evidence and pins.
    pub evidence_tree: Vec<PathStep>,
    /// Analyst operations in force on its sources.
    pub constraints: Vec<OpRef>,
    /// Its lineage.
    pub lineage: Vec<LineageRecord>,
    /// Plain-text account.
    pub text: String,
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

fn detail_text(c: &Contribution) -> (String, String) {
    match &c.detail {
        ContributionDetail::Value {
            display,
            prior_frequency,
        } => {
            let d = match prior_frequency {
                Some(p) => format!("{} {display} (global frequency {p:.4})", c.kind.label()),
                None => format!("{} {display}", c.kind.label()),
            };
            (display.clone(), d)
        }
        ContributionDetail::Honeytoken { relation, display } => {
            let d = match relation {
                TokenRelation::IssuedToAUsedByB => {
                    format!("honeytoken {display} issued to a, used by b")
                }
                TokenRelation::IssuedToBUsedByA => {
                    format!("honeytoken {display} issued to b, used by a")
                }
                TokenRelation::CoUse => format!("honeytoken {display} used by both"),
            };
            (display.clone(), d)
        }
        ContributionDetail::Behaviour {
            similarity,
            timing_similarity,
            ..
        } => {
            let sim = f64::from(*similarity) / 1000.0;
            let d = match timing_similarity {
                Some(t) => format!(
                    "behaviour sequences {sim:.2} similar, timing {:.2} similar",
                    f64::from(*t) / 1000.0
                ),
                None => format!("behaviour sequences {sim:.2} similar"),
            };
            (format!("similarity {sim:.2}"), d)
        }
    }
}

fn top_reasons(v: &LinkView, n: usize) -> String {
    let parts: Vec<String> = v
        .contributions
        .iter()
        .filter(|c| c.strength > 0.0)
        .take(n)
        .map(|c| format!("{} ({:.2})", c.detail, c.strength))
        .collect();
    if parts.is_empty() {
        "no evidence that carries weight".into()
    } else {
        parts.join("; ")
    }
}

impl Clusterer {
    fn view_of(
        &self,
        pair: &PairKey,
        contributions: &BTreeMap<ContribKey, Contribution>,
        score: &LinkScore,
        stored: bool,
    ) -> LinkView {
        let record = self.st.links.get(pair);
        let mut cv: Vec<ContributionView> = score
            .items
            .iter()
            .filter_map(|it| {
                let c = contributions.get(&it.key)?;
                let (value, detail) = detail_text(c);
                Some(ContributionView {
                    kind: c.kind,
                    class: c.kind.class(),
                    value,
                    digest: c.digest,
                    strength: round3(it.strength),
                    population: it.population,
                    factor: round3(it.factor),
                    rejected: it.rejected,
                    detail,
                    a: c.a.clone(),
                    b: c.b.clone(),
                    first_seen: c.first_seen,
                    last_seen: c.last_seen,
                })
            })
            .collect();
        cv.sort_by(|x, y| {
            y.strength
                .partial_cmp(&x.strength)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(x.kind.cmp(&y.kind))
                .then(x.digest.cmp(&y.digest))
        });
        LinkView {
            a: pair.a.clone(),
            b: pair.b.clone(),
            stored,
            strength: round3(score.strength),
            eligible: score.eligible,
            transitive: score.transitive,
            classes: EvidenceClass::ALL
                .iter()
                .filter_map(|c| {
                    let s = score.classes.get(c.rank()).copied().unwrap_or(0.0);
                    (s > 1e-9).then(|| ClassStrength {
                        class: *c,
                        strength: round3(s),
                    })
                })
                .collect(),
            contributions: cv,
            first_seen: contributions.values().map(|c| c.first_seen).min(),
            last_seen: contributions.values().map(|c| c.last_seen).max(),
            established_at: record.and_then(|r| r.established_at),
            analyst_ops: self.cx.pair_ops.get(pair).cloned().unwrap_or_default(),
            config_revision: self.cfg.revision.clone(),
        }
    }

    /// The link between two sources, scored now: the stored link, or, when none is stored,
    /// what they currently share. `None` when they share nothing or are the same source.
    pub fn link(&self, a: &SourceId, b: &SourceId) -> Option<LinkView> {
        let pair = PairKey::new(a, b)?;
        if let Some(r) = self.st.links.get(&pair) {
            let score = self.score(r);
            return Some(self.view_of(&pair, &r.contributions, &score, true));
        }
        let (sa, sb) = (self.st.sources.get(&pair.a)?, self.st.sources.get(&pair.b)?);
        let fresh = shared_evidence(&self.cfg, sa, sb);
        if fresh.is_empty() {
            return None;
        }
        let score = score_link(&self.cfg, &fresh, self.cx.rejected(&pair), &self.st.index);
        Some(self.view_of(&pair, &fresh, &score, false))
    }

    fn op_ref(&self, op: &OpId) -> Option<OpRef> {
        self.st.ops.iter().find(|o| &o.id == op).map(|o| OpRef {
            op: o.id.clone(),
            action: o.action.name().into(),
            author: o.author.clone(),
            reason: o.reason.clone(),
            at: o.at,
        })
    }

    /// Internal edges of a set of sources: (pair, fixed strength, via-op). Pins weigh more
    /// than any automatic link.
    fn internal_edges(&self, members: &BTreeSet<SourceId>) -> Vec<(PairKey, u32, Option<OpId>)> {
        let mut out: BTreeMap<PairKey, (u32, Option<OpId>)> = BTreeMap::new();
        for s in members {
            if let Some(adj) = self.st.adjacency.get(s) {
                for t in adj {
                    if t > s
                        && members.contains(t)
                        && let Some(p) = PairKey::new(s, t)
                        && let Some(sc) = self.score_pair(&p)
                        && sc.eligible
                    {
                        out.insert(p, (sc.fixed, None));
                    }
                }
            }
        }
        for (op, group) in &self.cx.groups {
            let inside: Vec<&SourceId> = group.iter().filter(|s| members.contains(*s)).collect();
            if let Some((first, rest)) = inside.split_first() {
                for t in rest {
                    if let Some(p) = PairKey::new(first, t) {
                        out.insert(p, (1_000_001, Some(op.clone())));
                    }
                }
            }
        }
        out.into_iter().map(|(p, (w, op))| (p, w, op)).collect()
    }

    fn step(&self, from: &SourceId, to: &SourceId, op: Option<&OpId>) -> Option<PathStep> {
        let via = match op {
            Some(op) => StepVia::Analyst {
                op: self.op_ref(op)?,
            },
            None => StepVia::Link {
                link: Box::new(self.link(from, to)?),
            },
        };
        Some(PathStep {
            from: from.clone(),
            to: to.clone(),
            via,
        })
    }

    pub(crate) fn cohesion_of(&self, members: &BTreeSet<SourceId>) -> Cohesion {
        let n = members.len();
        if n < 2 {
            return Cohesion {
                size: n,
                average_linkage: 1.0,
                linked_pair_fraction: 1.0,
                weakest_member: None,
                weakest_average: None,
            };
        }
        let mut weight: BTreeMap<PairKey, f64> = BTreeMap::new();
        for s in members {
            if let Some(adj) = self.st.adjacency.get(s) {
                for t in adj {
                    if t > s
                        && members.contains(t)
                        && let Some(p) = PairKey::new(s, t)
                        && let Some(sc) = self.score_pair(&p)
                    {
                        weight.insert(p, if sc.eligible { sc.strength } else { 0.0 });
                    }
                }
            }
        }
        for (_, group) in &self.cx.groups {
            let inside: Vec<&SourceId> = group.iter().filter(|s| members.contains(*s)).collect();
            for (i, x) in inside.iter().enumerate() {
                for y in inside.iter().skip(i + 1) {
                    if let Some(p) = PairKey::new(x, y) {
                        weight.insert(p, 1.0);
                    }
                }
            }
        }
        let pairs = (n as f64) * (n as f64 - 1.0) / 2.0;
        let sum: f64 = weight.values().sum();
        let linked = weight.values().filter(|w| **w > 0.0).count() as f64;
        let mut per: BTreeMap<&SourceId, f64> = members.iter().map(|m| (m, 0.0)).collect();
        for (p, w) in &weight {
            if let Some(v) = per.get_mut(&p.a) {
                *v += w;
            }
            if let Some(v) = per.get_mut(&p.b) {
                *v += w;
            }
        }
        let weakest = per
            .iter()
            .map(|(m, s)| (*m, s / (n as f64 - 1.0)))
            .min_by(|a, b| {
                a.1.partial_cmp(&b.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then(a.0.cmp(b.0))
            });
        Cohesion {
            size: n,
            average_linkage: round3(sum / pairs),
            linked_pair_fraction: round3(linked / pairs),
            weakest_member: weakest.map(|(m, _)| m.clone()),
            weakest_average: weakest.map(|(_, w)| round3(w)),
        }
    }

    /// Strongest (widest) path from `a` to `b` within `members`.
    fn widest_path(
        &self,
        members: &BTreeSet<SourceId>,
        a: &SourceId,
        b: &SourceId,
    ) -> Vec<PathStep> {
        let edges = self.internal_edges(members);
        type Neighbours<'a> = Vec<(&'a SourceId, u32, Option<&'a OpId>)>;
        let mut adj: BTreeMap<&SourceId, Neighbours<'_>> = BTreeMap::new();
        for (p, w, op) in &edges {
            adj.entry(&p.a).or_default().push((&p.b, *w, op.as_ref()));
            adj.entry(&p.b).or_default().push((&p.a, *w, op.as_ref()));
        }
        let mut best: BTreeMap<&SourceId, u32> = BTreeMap::new();
        let mut prev: BTreeMap<&SourceId, (&SourceId, Option<&OpId>)> = BTreeMap::new();
        let mut heap = BinaryHeap::new();
        best.insert(a, u32::MAX);
        heap.push((u32::MAX, Reverse(a)));
        while let Some((w, Reverse(x))) = heap.pop() {
            if best.get(x).is_some_and(|b| *b > w) {
                continue;
            }
            if x == b {
                break;
            }
            for &(y, ew, op) in adj.get(x).map(Vec::as_slice).unwrap_or(&[]) {
                let nw = w.min(ew);
                if best.get(y).is_none_or(|bw| nw > *bw) {
                    best.insert(y, nw);
                    prev.insert(y, (x, op));
                    heap.push((nw, Reverse(y)));
                }
            }
        }
        let mut steps = Vec::new();
        let mut cur = b;
        let mut guard = members.len().saturating_add(1);
        while cur != a && guard > 0 {
            guard -= 1;
            let Some(&(p, op)) = prev.get(cur) else {
                return Vec::new();
            };
            if let Some(s) = self.step(p, cur, op) {
                steps.push(s);
            }
            cur = p;
        }
        steps.reverse();
        steps
    }

    /// Why `a` and `b` are, or are not, in the same actor.
    pub fn explain_pair(&self, a: &SourceId, b: &SourceId) -> PairExplanation {
        let actor_a = self.actor_of(a).cloned();
        let actor_b = self.actor_of(b).cloned();
        let direct = self.link(a, b);
        let mut path = Vec::new();
        let verdict = if !self.st.sources.contains_key(a) || !self.st.sources.contains_key(b) {
            PairVerdict::UnknownSource
        } else if actor_a.is_some() && actor_a == actor_b {
            if let Some(rec) = actor_a.as_ref().and_then(|x| self.actor(x)) {
                path = self.widest_path(&rec.members, a, b);
            }
            PairVerdict::SameActor
        } else {
            let (ca, cb) = (self.cx.closure(a), self.cx.closure(b));
            let ta = self.cx.tags_of(
                actor_a
                    .as_ref()
                    .and_then(|x| self.actor(x))
                    .map(|r| r.members.iter().collect::<Vec<_>>())
                    .unwrap_or_default()
                    .into_iter()
                    .chain(ca.iter()),
            );
            let tb = self.cx.tags_of(
                actor_b
                    .as_ref()
                    .and_then(|x| self.actor(x))
                    .map(|r| r.members.iter().collect::<Vec<_>>())
                    .unwrap_or_default()
                    .into_iter()
                    .chain(cb.iter()),
            );
            if let Some(op) = self.cx.separating_op(&ta, &tb) {
                PairVerdict::KeptApart { op }
            } else {
                match &direct {
                    None => PairVerdict::NoSharedEvidence,
                    Some(v)
                        if !v.contributions.is_empty()
                            && v.contributions.iter().all(|c| c.rejected) =>
                    {
                        PairVerdict::Rejected
                    }
                    Some(v) if v.eligible => {
                        let review = [&actor_a, &actor_b]
                            .iter()
                            .filter_map(|x| x.as_ref().and_then(|x| self.actor(x)))
                            .any(|r| r.review_required);
                        if review {
                            PairVerdict::ReviewLimit
                        } else {
                            PairVerdict::InsufficientCohesion
                        }
                    }
                    Some(v) if v.strength >= self.cfg.clustering.join_threshold => {
                        PairVerdict::NotSufficientAlone
                    }
                    Some(_) => PairVerdict::BelowJoinThreshold,
                }
            }
        };
        let text = self.pair_text(a, b, &actor_a, &verdict, direct.as_ref(), &path);
        PairExplanation {
            a: a.clone(),
            b: b.clone(),
            actor_a,
            actor_b,
            verdict,
            direct,
            path,
            text,
        }
    }

    fn pair_text(
        &self,
        a: &SourceId,
        b: &SourceId,
        actor: &Option<ActorId>,
        verdict: &PairVerdict,
        direct: Option<&LinkView>,
        path: &[PathStep],
    ) -> String {
        let join = self.cfg.clustering.join_threshold;
        match verdict {
            PairVerdict::SameActor => {
                let actor = actor.as_ref().map(ActorId::as_str).unwrap_or("?");
                let mut t = format!("{a} and {b} belong to actor {actor}.");
                for s in path {
                    match &s.via {
                        StepVia::Link { link } => t.push_str(&format!(
                            " {} → {}: {}, strength {:.2}.",
                            s.from,
                            s.to,
                            top_reasons(link, 3),
                            link.strength
                        )),
                        StepVia::Analyst { op } => t.push_str(&format!(
                            " {} → {}: {} by {} ({}): \"{}\".",
                            s.from, s.to, op.action, op.author, op.op, op.reason
                        )),
                    }
                }
                t
            }
            PairVerdict::UnknownSource => format!("{a} or {b} is not a known source."),
            PairVerdict::KeptApart { op } => {
                let who = self
                    .op_ref(op)
                    .map(|o| format!("{} by {} (\"{}\")", o.action, o.author, o.reason))
                    .unwrap_or_else(|| op.to_string());
                format!("{a} and {b} are kept apart by analyst operation {op}: {who}.")
            }
            PairVerdict::NoSharedEvidence => format!("{a} and {b} share no evidence."),
            PairVerdict::Rejected => {
                format!("An analyst rejected all evidence linking {a} and {b}.")
            }
            PairVerdict::BelowJoinThreshold => format!(
                "{a} and {b} are linked at {:.2}, below the join threshold {join:.2}: {}.",
                direct.map(|d| d.strength).unwrap_or(0.0),
                direct.map(|d| top_reasons(d, 3)).unwrap_or_default()
            ),
            PairVerdict::NotSufficientAlone => format!(
                "{a} and {b} are linked at {:.2}, but only by evidence that is never sufficient alone (infrastructure, or a single fingerprint kind): {}.",
                direct.map(|d| d.strength).unwrap_or(0.0),
                direct.map(|d| top_reasons(d, 3)).unwrap_or_default()
            ),
            PairVerdict::InsufficientCohesion => format!(
                "{a} and {b} are linked at {:.2} ({}), but their groups are not cohesive enough to merge: on average their sources are not linked at {:.2} or more.",
                direct.map(|d| d.strength).unwrap_or(0.0),
                direct.map(|d| top_reasons(d, 3)).unwrap_or_default(),
                self.cfg.clustering.cohesion_threshold
            ),
            PairVerdict::ReviewLimit => format!(
                "{a} and {b} are linked, but merging would exceed the review limit; an analyst must raise it."
            ),
        }
    }

    /// What holds an actor together.
    pub fn explain_actor(&self, id: &ActorId) -> Option<ActorExplanation> {
        let rec = self.actor(id)?;
        let members = &rec.members;
        let cohesion = self.cohesion_of(members);
        // Maximum spanning tree (Kruskal), pins first.
        let mut edges = self.internal_edges(members);
        edges.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(&y.0)));
        let idx: BTreeMap<&SourceId, usize> =
            members.iter().enumerate().map(|(i, s)| (s, i)).collect();
        let mut parent: Vec<usize> = (0..members.len()).collect();
        fn find(p: &mut [usize], mut x: usize) -> usize {
            while let Some(&q) = p.get(x) {
                if q == x {
                    break;
                }
                let g = p.get(q).copied().unwrap_or(q);
                if let Some(slot) = p.get_mut(x) {
                    *slot = g;
                }
                x = q;
            }
            x
        }
        let mut tree = Vec::new();
        for (p, _, op) in &edges {
            let (Some(&i), Some(&j)) = (idx.get(&p.a), idx.get(&p.b)) else {
                continue;
            };
            let (ri, rj) = (find(&mut parent, i), find(&mut parent, j));
            if ri == rj {
                continue;
            }
            if let Some(slot) = parent.get_mut(ri) {
                *slot = rj;
            }
            if let Some(s) = self.step(&p.a, &p.b, op.as_ref()) {
                tree.push(s);
            }
        }
        let mut constraint_ops: BTreeSet<OpId> = BTreeSet::new();
        for (op, g) in &self.cx.groups {
            if g.iter().any(|s| members.contains(s)) {
                constraint_ops.insert(op.clone());
            }
        }
        for s in members {
            if let Some(tags) = self.cx.cannot.get(s) {
                for (k, _) in tags {
                    if let Some(op) = self
                        .cx
                        .cannot_ops
                        .get(usize::try_from(*k).unwrap_or(usize::MAX))
                    {
                        constraint_ops.insert(op.clone());
                    }
                }
            }
        }
        for (p, ops) in &self.cx.pair_ops {
            if members.contains(&p.a) || members.contains(&p.b) {
                constraint_ops.extend(ops.iter().cloned());
            }
        }
        let constraints: Vec<OpRef> = constraint_ops
            .iter()
            .filter_map(|o| self.op_ref(o))
            .collect();
        let lineage = self.lineage(id);
        let mut class_count: BTreeMap<EvidenceClass, usize> = BTreeMap::new();
        for s in &tree {
            if let StepVia::Link { link } = &s.via
                && let Some(c) = link.classes.iter().max_by(|x, y| {
                    x.strength
                        .partial_cmp(&y.strength)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
            {
                *class_count.entry(c.class).or_insert(0) += 1;
            }
        }
        let pins = tree
            .iter()
            .filter(|s| matches!(s.via, StepVia::Analyst { .. }))
            .count();
        let mut text = format!(
            "Actor {id}{} groups {} source{}.",
            rec.name
                .as_ref()
                .map(|n| format!(" ({n})"))
                .unwrap_or_default(),
            members.len(),
            if members.len() == 1 { "" } else { "s" }
        );
        if !class_count.is_empty() || pins > 0 {
            let mut parts: Vec<String> = class_count
                .iter()
                .map(|(c, n)| format!("{n} by {} evidence", c.label()))
                .collect();
            if pins > 0 {
                parts.push(format!("{pins} by analyst constraints"));
            }
            text.push_str(&format!(
                " Its sources are held together by {} link{}: {}.",
                tree.len(),
                if tree.len() == 1 { "" } else { "s" },
                parts.join(", ")
            ));
        }
        if members.len() > 1 {
            text.push_str(&format!(
                " Average linkage {:.2}, {:.0}% of pairs linked.",
                cohesion.average_linkage,
                cohesion.linked_pair_fraction * 100.0
            ));
            if let (Some(m), Some(w)) = (&cohesion.weakest_member, cohesion.weakest_average) {
                text.push_str(&format!(" Weakest member: {m} (average link {w:.2})."));
            }
        }
        if !constraints.is_empty() {
            text.push_str(&format!(
                " {} analyst operation(s) in force.",
                constraints.len()
            ));
        }
        if rec.review_required {
            text.push_str(" Growth stopped at the review limit: needs review.");
        }
        Some(ActorExplanation {
            actor: id.clone(),
            name: rec.name.clone(),
            sources: members.iter().cloned().collect(),
            cohesion,
            evidence_tree: tree,
            constraints,
            lineage,
            text,
        })
    }
}
