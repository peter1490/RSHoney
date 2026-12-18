//! Links between sources: the evidence pairs behind them and their calibrated strength.
//!
//! ## Combination rule
//!
//! Each shared value contributes a strength `s` in 0–1 from its kind's rule and its
//! population discount. Within a class, contributions combine by noisy-OR
//! (`1 - Π(1 - s)`) and the result is capped by the class cap. Fingerprints first keep the
//! strongest value per fingerprint kind (two TLS values from one client are not
//! independent); with fewer than `min_kinds_for_standalone` kinds the class is capped at
//! `single_kind_cap`, which validation keeps below the join threshold. Classes then combine
//! by noisy-OR again. Noisy-OR is the same as adding evidence weights `w = -ln(1 - s)`, so
//! independent weak evidence accumulates while no single weak item can dominate.
//!
//! A link is **eligible** to join two sources when its combined strength reaches the join
//! threshold *and* it contains a stand-alone class (honeytoken, artifact, behaviour, or
//! fingerprints of enough distinct kinds) or at least two contributing classes of which one
//! is not infrastructure. Infrastructure alone, or one fingerprint kind alone, can therefore
//! never join two sources, whatever the configuration's strengths.
//!
//! ## Populations
//!
//! A value's population is the number of sources that ever carried it: exact while the
//! index holds the value, a Count-Min estimate (never lower) once it was forgotten.
//! Populations never decrease, so a link's strength can only fall until new evidence
//! arrives. Behaviour has no single value: two similar sketches are discounted by the
//! larger of (a) the commonest locality-sensitive band they share and (b) the median
//! population of the signature positions they share. Bands fragment across near-duplicate
//! scripts, and the median keeps one common command inside a rare script from discounting
//! it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::config::ClusterConfig;
use crate::evidence::{EvidenceClass, EvidenceKind};
use crate::ids::{EventRef, SourceId, Timestamp, ValueDigest, map_vec};
use crate::index::{Index, IndexKey};
use crate::source::SourceState;

/// Fixed-point scale of strengths used for clustering (exact, order-independent sums).
pub(crate) const SCALE: f64 = 1_000_000.0;

/// Converts a strength to fixed point.
pub(crate) fn to_fixed(x: f64) -> u32 {
    if !x.is_finite() {
        return 0;
    }
    (x.clamp(0.0, 1.0) * SCALE).round() as u32
}

/// Converts fixed point back to a strength.
pub(crate) fn from_fixed(x: u32) -> f64 {
    f64::from(x) / SCALE
}

/// Key of one contribution within a link: the value (or, for behaviour, the sketch pair).
pub type ContribKey = IndexKey;

/// An unordered pair of distinct sources, stored in order.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PairKey {
    /// The smaller source identifier.
    pub a: SourceId,
    /// The larger source identifier.
    pub b: SourceId,
}

impl PairKey {
    /// The ordered pair, or `None` when both are the same source.
    pub fn new(x: &SourceId, y: &SourceId) -> Option<Self> {
        match x.cmp(y) {
            std::cmp::Ordering::Less => Some(Self {
                a: x.clone(),
                b: y.clone(),
            }),
            std::cmp::Ordering::Greater => Some(Self {
                a: y.clone(),
                b: x.clone(),
            }),
            std::cmp::Ordering::Equal => None,
        }
    }

    /// The other end of the pair.
    pub fn other(&self, s: &SourceId) -> &SourceId {
        if s == &self.a { &self.b } else { &self.a }
    }
}

/// Where one side of a contribution was observed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    /// The pipeline event.
    pub event: EventRef,
    /// When.
    pub at: Timestamp,
}

/// How a honeytoken ties the two sources.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenRelation {
    /// Handed to source `a`, used by source `b`.
    IssuedToAUsedByB,
    /// Handed to source `b`, used by source `a`.
    IssuedToBUsedByA,
    /// Both used it; neither was seen receiving it.
    CoUse,
}

/// Kind-specific detail of a contribution.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContributionDetail {
    /// The same canonical value on both sides.
    Value {
        /// Printable rendering.
        display: String,
        /// Highest external frequency estimate reported (fingerprints).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prior_frequency: Option<f64>,
    },
    /// A honeytoken.
    Honeytoken {
        /// How it ties the sources.
        relation: TokenRelation,
        /// Printable rendering of the token.
        display: String,
    },
    /// Similar behaviour sketches.
    Behaviour {
        /// Estimated sequence similarity, thousandths.
        similarity: u16,
        /// Timing-shape similarity, thousandths, when both sides have one.
        timing_similarity: Option<u16>,
        /// Sketch bands both sides share.
        shared_bands: Vec<ValueDigest>,
        /// Signature positions both sides share; with the bands, their populations discount
        /// the link.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        shared_hashes: Vec<ValueDigest>,
        /// Sketch on side `a`.
        sketch_a: ValueDigest,
        /// Sketch on side `b`.
        sketch_b: ValueDigest,
    },
}

/// One evidence pair behind a link.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Contribution {
    /// Evidence kind.
    pub kind: EvidenceKind,
    /// Value digest (token digest; sketch-pair digest for behaviour).
    pub digest: ValueDigest,
    /// Kind-specific detail.
    pub detail: ContributionDetail,
    /// Where side `a` showed it.
    pub a: EvidenceRef,
    /// Where side `b` showed it.
    pub b: EvidenceRef,
    /// When both sides first had it.
    pub first_seen: Timestamp,
    /// Last time either side showed it.
    pub last_seen: Timestamp,
}

/// A stored link.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinkRecord {
    /// Smaller source.
    pub a: SourceId,
    /// Larger source.
    pub b: SourceId,
    /// Evidence pairs.
    #[serde(with = "map_vec")]
    pub contributions: BTreeMap<ContribKey, Contribution>,
    /// Earliest contribution.
    pub first_seen: Timestamp,
    /// Latest contribution.
    pub last_seen: Timestamp,
    /// When the link first became eligible to join its sources.
    pub established_at: Option<Timestamp>,
    /// Strength in millionths at the last evaluation. Populations only grow, so this is an
    /// upper bound of the current strength; used to choose which link to evict.
    #[serde(default)]
    pub last_strength: u32,
}

/// One contribution after scoring.
#[derive(Clone, Debug, PartialEq)]
pub struct ScoredContribution {
    /// Its key.
    pub key: ContribKey,
    /// Effective strength after discounts (0 when rejected or common).
    pub strength: f64,
    /// Population used for the discount.
    pub population: u32,
    /// Discount factor applied (population times prior).
    pub factor: f64,
    /// Rejected by an analyst.
    pub rejected: bool,
}

/// The score of a link.
#[derive(Clone, Debug, PartialEq)]
pub struct LinkScore {
    /// Combined strength, 0–1.
    pub strength: f64,
    /// Fixed-point strength.
    pub fixed: u32,
    /// Class strengths after caps, indexed by [`EvidenceClass::rank`].
    pub classes: [f64; 5],
    /// May join its sources.
    pub eligible: bool,
    /// Strong enough to be transitive.
    pub transitive: bool,
    /// Contains a stand-alone class.
    pub standalone: bool,
    /// Per-contribution detail.
    pub items: Vec<ScoredContribution>,
}

impl LinkScore {
    /// Classes that contribute, strongest class first.
    pub fn contributing_classes(&self) -> Vec<EvidenceClass> {
        EvidenceClass::ALL
            .iter()
            .copied()
            .filter(|c| self.classes.get(c.rank()).copied().unwrap_or(0.0) > 1e-9)
            .collect()
    }
}

pub(crate) fn prior_factor(cfg: &ClusterConfig, p: Option<f64>) -> f64 {
    match p {
        Some(p) if p.is_finite() => {
            let common = cfg.fingerprint.prior_common_frequency;
            (1.0 - p.clamp(0.0, 1.0) / common).clamp(0.0, 1.0)
        }
        _ => 1.0,
    }
}

/// Scores a set of contributions against current populations.
pub(crate) fn score_link(
    cfg: &ClusterConfig,
    contributions: &BTreeMap<ContribKey, Contribution>,
    rejected: Option<&BTreeSet<ContribKey>>,
    index: &Index,
) -> LinkScore {
    let mut survival = [1.0f64; 5];
    let mut fp_best: BTreeMap<EvidenceKind, f64> = BTreeMap::new();
    let mut items = Vec::with_capacity(contributions.len());
    for (key, c) in contributions {
        let is_rejected = rejected.is_some_and(|r| r.contains(key));
        let (strength, population, factor) = match (&c.detail, key.kind.class()) {
            (ContributionDetail::Honeytoken { relation, .. }, _) => {
                let users = index.df(&IndexKey::new(EvidenceKind::HoneytokenUsed, c.digest));
                let issuers = index.df(&IndexKey::new(EvidenceKind::HoneytokenIssued, c.digest));
                let h = &cfg.honeytoken;
                let uf = h.users.factor(users);
                match relation {
                    TokenRelation::CoUse => (h.co_use_strength * uf, users, uf),
                    _ => {
                        let f = uf * h.issuers.factor(issuers);
                        (h.reuse_strength * f, users, f)
                    }
                }
            }
            (
                ContributionDetail::Behaviour {
                    similarity,
                    timing_similarity,
                    shared_bands,
                    shared_hashes,
                    ..
                },
                _,
            ) => {
                let b = &cfg.behaviour;
                let sim = f64::from(*similarity) / 1000.0;
                // How common is the shared behaviour? Band values fragment across
                // near-duplicate scripts, so the commonest shared band is only a lower bound;
                // the median population of the shared signature positions counts the sources
                // doing the same thing without letting one common command dominate.
                let band_df = shared_bands
                    .iter()
                    .map(|d| index.df(&IndexKey::new(EvidenceKind::BehaviourBand, *d)))
                    .max()
                    .unwrap_or(0);
                let mut hash_dfs: Vec<u32> = shared_hashes
                    .iter()
                    .map(|d| index.df(&IndexKey::new(EvidenceKind::BehaviourHash, *d)))
                    .collect();
                hash_dfs.sort_unstable();
                let hash_df = hash_dfs.get(hash_dfs.len() / 2).copied().unwrap_or(0);
                let df = band_df.max(hash_df).max(1);
                let f = b.discount.factor(df);
                if sim + 1e-12 < b.similarity_threshold {
                    (0.0, df, f)
                } else {
                    let tf = match timing_similarity {
                        Some(t) => 1.0 - b.timing_weight * (1.0 - f64::from(*t) / 1000.0),
                        None => 1.0 - b.timing_weight / 2.0,
                    };
                    (b.strength * sim * tf.clamp(0.0, 1.0) * f, df, f)
                }
            }
            (
                ContributionDetail::Value {
                    prior_frequency, ..
                },
                class,
            ) => {
                let df = index.df(key);
                match cfg.kind_rule(key.kind) {
                    Some(rule) => {
                        let local = rule.discount.factor(df);
                        if class == EvidenceClass::Fingerprint {
                            let w = local * prior_factor(cfg, *prior_frequency);
                            if w < cfg.fingerprint.min_weight {
                                (0.0, df, w)
                            } else {
                                (rule.strength * w, df, w)
                            }
                        } else {
                            (rule.strength * local, df, local)
                        }
                    }
                    None => (0.0, df, 0.0),
                }
            }
        };
        let strength = if is_rejected || !strength.is_finite() {
            0.0
        } else {
            strength.clamp(0.0, 1.0)
        };
        let class = key.kind.class();
        if strength > 0.0 {
            if class == EvidenceClass::Fingerprint {
                let e = fp_best.entry(key.kind).or_insert(0.0);
                if strength > *e {
                    *e = strength;
                }
            } else if let Some(s) = survival.get_mut(class.rank()) {
                *s *= 1.0 - strength;
            }
        }
        items.push(ScoredContribution {
            key: *key,
            strength,
            population,
            factor,
            rejected: is_rejected,
        });
    }
    let fp_kinds = fp_best.values().filter(|s| **s > 0.0).count();
    let fp_survival: f64 = fp_best.values().map(|s| 1.0 - s).product();
    let mut classes = [0.0f64; 5];
    let cap = |raw: f64, c: f64| raw.min(c).max(0.0);
    let f = &cfg.fingerprint;
    let fp_standalone =
        fp_kinds >= usize::try_from(f.min_kinds_for_standalone).unwrap_or(usize::MAX);
    classes[0] = cap(1.0 - survival[0], 0.999);
    classes[1] = cap(1.0 - survival[1], cfg.artifact.class_cap);
    classes[2] = if fp_standalone {
        cap(1.0 - fp_survival, f.class_cap)
    } else {
        cap(1.0 - fp_survival, f.single_kind_cap.min(f.class_cap))
    };
    classes[3] = cap(1.0 - survival[3], cfg.behaviour.class_cap);
    classes[4] = cap(1.0 - survival[4], cfg.infrastructure.class_cap);
    let combined = 1.0 - classes.iter().map(|c| 1.0 - c).product::<f64>();
    let fixed = to_fixed(combined);
    let contributing = classes.iter().filter(|c| **c > 1e-9).count();
    let non_infra = classes.iter().take(4).any(|c| *c > 1e-9);
    let standalone = classes[0] > 1e-9
        || classes[1] > 1e-9
        || (fp_standalone && classes[2] > 1e-9)
        || classes[3] > 1e-9;
    let c = &cfg.clustering;
    let eligible =
        fixed >= to_fixed(c.join_threshold) && (standalone || (contributing >= 2 && non_infra));
    let transitive = eligible && fixed >= to_fixed(c.transitive_threshold);
    LinkScore {
        strength: from_fixed(fixed),
        fixed,
        classes,
        eligible,
        transitive,
        standalone,
        items,
    }
}

fn eref(event: &EventRef, at: Timestamp) -> EvidenceRef {
    EvidenceRef {
        event: event.clone(),
        at,
    }
}

/// Everything sources `a` and `b` (`a < b`) share right now.
pub(crate) fn shared_evidence(
    cfg: &ClusterConfig,
    a: &SourceState,
    b: &SourceState,
) -> BTreeMap<ContribKey, Contribution> {
    let mut out = BTreeMap::new();
    // Values present on both sides (honeytokens handled below).
    let (small, large, small_is_a) = if a.evidence.len() <= b.evidence.len() {
        (&a.evidence, &b.evidence, true)
    } else {
        (&b.evidence, &a.evidence, false)
    };
    for (key, es) in small {
        if key.kind.class() == EvidenceClass::Honeytoken {
            continue;
        }
        let Some(el) = large.get(key) else { continue };
        let (ea, eb) = if small_is_a { (es, el) } else { (el, es) };
        let prior = match (ea.prior_frequency, eb.prior_frequency) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (x, y) => x.or(y),
        };
        out.insert(
            *key,
            Contribution {
                kind: key.kind,
                digest: key.digest,
                detail: ContributionDetail::Value {
                    display: ea.display.clone(),
                    prior_frequency: prior,
                },
                a: eref(&ea.first_event, ea.first_seen),
                b: eref(&eb.first_event, eb.first_seen),
                first_seen: ea.first_seen.max(eb.first_seen),
                last_seen: ea.last_seen.max(eb.last_seen),
            },
        );
    }
    // Honeytokens: issued to one side and used by the other, or used by both.
    let tokens = |s: &SourceState, kind: EvidenceKind| -> BTreeSet<ValueDigest> {
        s.evidence
            .keys()
            .filter(|k| k.kind == kind)
            .map(|k| k.digest)
            .collect()
    };
    let (ai, au) = (
        tokens(a, EvidenceKind::HoneytokenIssued),
        tokens(a, EvidenceKind::HoneytokenUsed),
    );
    let (bi, bu) = (
        tokens(b, EvidenceKind::HoneytokenIssued),
        tokens(b, EvidenceKind::HoneytokenUsed),
    );
    let all: BTreeSet<ValueDigest> = ai.union(&au).chain(bi.union(&bu)).copied().collect();
    for d in all {
        let relation = if ai.contains(&d) && bu.contains(&d) {
            TokenRelation::IssuedToAUsedByB
        } else if bi.contains(&d) && au.contains(&d) {
            TokenRelation::IssuedToBUsedByA
        } else if au.contains(&d) && bu.contains(&d) {
            TokenRelation::CoUse
        } else {
            continue;
        };
        let (ka, kb) = match relation {
            TokenRelation::IssuedToAUsedByB => {
                (EvidenceKind::HoneytokenIssued, EvidenceKind::HoneytokenUsed)
            }
            TokenRelation::IssuedToBUsedByA => {
                (EvidenceKind::HoneytokenUsed, EvidenceKind::HoneytokenIssued)
            }
            TokenRelation::CoUse => (EvidenceKind::HoneytokenUsed, EvidenceKind::HoneytokenUsed),
        };
        let (Some(ea), Some(eb)) = (
            a.evidence.get(&IndexKey::new(ka, d)),
            b.evidence.get(&IndexKey::new(kb, d)),
        ) else {
            continue;
        };
        let key = IndexKey::new(EvidenceKind::HoneytokenUsed, d);
        out.insert(
            key,
            Contribution {
                kind: EvidenceKind::HoneytokenUsed,
                digest: d,
                detail: ContributionDetail::Honeytoken {
                    relation,
                    display: ea.display.clone(),
                },
                a: eref(&ea.first_event, ea.first_seen),
                b: eref(&eb.first_event, eb.first_seen),
                first_seen: ea.first_seen.max(eb.first_seen),
                last_seen: ea.last_seen.max(eb.last_seen),
            },
        );
    }
    // Behaviour: every pair of sketches above the similarity threshold.
    let thr = cfg.behaviour.similarity_threshold;
    for sa in &a.sketches {
        for sb in &b.sketches {
            let sim = sa.sketch.similarity(&sb.sketch);
            if sim + 1e-12 < thr {
                continue;
            }
            let timing = sa
                .sketch
                .timing_similarity(&sb.sketch)
                .map(|t| (t * 1000.0).round() as u16);
            let bands_b: BTreeSet<&ValueDigest> = sb.bands.iter().collect();
            let shared: Vec<ValueDigest> = sa
                .bands
                .iter()
                .filter(|d| bands_b.contains(d))
                .copied()
                .collect();
            let shared_hashes: Vec<ValueDigest> = sa
                .sketch
                .hashes
                .iter()
                .zip(&sb.sketch.hashes)
                .enumerate()
                .filter(|(_, (x, y))| x == y)
                .map(|(i, (h, _))| crate::behaviour::hash_key(i, sa.sketch.shingle, *h))
                .collect();
            let digest = ValueDigest::of("behaviour_pair", &[&sa.digest.0, &sb.digest.0]);
            out.insert(
                IndexKey::new(EvidenceKind::Behaviour, digest),
                Contribution {
                    kind: EvidenceKind::Behaviour,
                    digest,
                    detail: ContributionDetail::Behaviour {
                        similarity: (sim * 1000.0).round() as u16,
                        timing_similarity: timing,
                        shared_bands: shared,
                        shared_hashes,
                        sketch_a: sa.digest,
                        sketch_b: sb.digest,
                    },
                    a: eref(&sa.event, sa.first_seen),
                    b: eref(&sb.event, sb.first_seen),
                    first_seen: sa.first_seen.max(sb.first_seen),
                    last_seen: sa.last_seen.max(sb.last_seen),
                },
            );
        }
    }
    let cap = usize::try_from(cfg.limits.max_contributions_per_link).unwrap_or(usize::MAX);
    trim_contributions(&mut out, cap);
    out
}

/// Keeps at most `cap` contributions, strongest classes first, then by key.
pub(crate) fn trim_contributions(m: &mut BTreeMap<ContribKey, Contribution>, cap: usize) {
    if m.len() <= cap {
        return;
    }
    let mut keys: Vec<ContribKey> = m.keys().copied().collect();
    keys.sort_by_key(|k| (k.kind.class().rank(), *k));
    for k in keys.into_iter().skip(cap) {
        m.remove(&k);
    }
}
