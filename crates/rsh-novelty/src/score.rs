//! Transparent additive scoring (docs/06 §5).
//!
//! Each signal contributes a weighted, capped term; known signatures, validated routes,
//! benign source classes and analyst suppressions then *discount* the running total, each as an
//! explicit negative term; a final ceiling or floor term keeps the total in
//! `0..=max_total`. The breakdown therefore always sums to the total. Weights and thresholds
//! are a versioned serde config ([`ScoringConfig`]). There is no opaque model.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::features::{FeatureKind, FeatureResult};
use crate::followup::FollowUpKind;
use crate::observation::{RouteMatch, SourceClass};
use crate::span::Evidence;

/// Version of the scoring rules and of the default weights.
pub const SCORING_VERSION: u32 = 1;

/// Weight and cap of one feature term.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct WeightCap {
    /// Points at strength 1.
    pub weight: f64,
    /// Points at most.
    pub cap: f64,
}

/// Follow-up weights.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FollowUpWeights {
    /// A later request used a token the payload introduced.
    pub payload_echo: f64,
    /// A second stage after a quiet gap.
    pub second_stage: f64,
    /// Added when the delay recurs across sources.
    pub fixed_delay: f64,
    /// The source came back to this shape only.
    pub returned: f64,
    /// Follow-up points at most.
    pub cap: f64,
}

impl Default for FollowUpWeights {
    fn default() -> Self {
        Self {
            payload_echo: 15.0,
            second_stage: 5.0,
            fixed_delay: 4.0,
            returned: 6.0,
            cap: 20.0,
        }
    }
}

/// Multiplicative discounts (1.0 = no discount, 0.0 = suppress).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Discounts {
    /// A vuln-pack, IDS or scanner-template signature matched.
    pub signature_match: f64,
    /// An exact or parametric route answered.
    pub exact_route: f64,
    /// A validated class rule answered.
    pub validated_class_rule: f64,
    /// Research scanner source.
    pub research_scanner: f64,
    /// The team's own tooling.
    pub own_tooling: f64,
    /// Commodity bot source.
    pub commodity_bot: f64,
    /// Exploit sprayer source (1.0: sprayers can carry new exploits).
    pub exploit_sprayer: f64,
}

impl Default for Discounts {
    fn default() -> Self {
        Self {
            signature_match: 0.15,
            exact_route: 0.6,
            validated_class_rule: 0.7,
            research_scanner: 0.3,
            own_tooling: 0.0,
            commodity_bot: 0.6,
            exploit_sprayer: 1.0,
        }
    }
}

/// Versioned scoring configuration. Points are on a 0–100 scale by default.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScoringConfig {
    /// Bumped on every change, recorded in every score.
    pub version: u32,
    /// Ceiling of the total.
    pub max_total: f64,
    /// Observations scoring at least this create a candidate.
    pub queue_threshold: f64,
    /// Pre-authentication surface.
    pub pre_auth: f64,
    /// Added on top of `pre_auth` when the profile is an edge device.
    pub edge_device: f64,
    /// No route and no validated class rule answered.
    pub miss: f64,
    /// Only an unvalidated class rule answered.
    pub unvalidated_class_rule: f64,
    /// Route outcome unknown.
    pub unknown_route: f64,
    /// No signature matched.
    pub no_signature: f64,
    /// Weight and cap per feature kind.
    pub features: BTreeMap<FeatureKind, WeightCap>,
    /// Cap of all feature terms together (scaled proportionally above it).
    pub features_cap: f64,
    /// What the feature terms of a request that was not analysed in full are raised to. At
    /// `features_cap` (the default) padding a payload out of the analysed part can never
    /// lower its score; below it, it can.
    pub unscanned_floor: f64,
    /// Points for a never-seen template.
    pub rarity: f64,
    /// Count at which a template is no longer rare at all (log scale).
    pub rarity_saturation: u64,
    /// Points when few sources sent the template.
    pub few_sources: f64,
    /// Up to this many distinct sources counts as "few".
    pub few_sources_max: u64,
    /// Points when the source is narrow.
    pub focused_source: f64,
    /// Distinct templates at which a source counts as walking a list (log scale).
    pub breadth_saturation: u64,
    /// Focus divided by `1 + decoy_spread × (decoys − 1)`.
    pub decoy_spread: f64,
    /// Follow-up weights.
    pub follow_up: FollowUpWeights,
    /// Hands-on operator source.
    pub hands_on_operator_bonus: f64,
    /// Targeted source.
    pub targeted_bonus: f64,
    /// Multiplicative discounts.
    pub discounts: Discounts,
    /// Points per analyst template-prior step.
    pub template_prior_step: f64,
    /// Lowest template prior, in steps.
    pub template_prior_min_steps: i32,
    /// Highest template prior, in steps.
    pub template_prior_max_steps: i32,
    /// Multiplier change per analyst feature-prior step.
    pub feature_prior_step: f64,
    /// Lowest feature multiplier.
    pub feature_prior_min: f64,
    /// Highest feature multiplier.
    pub feature_prior_max: f64,
}

impl Default for ScoringConfig {
    fn default() -> Self {
        let features = [
            (FeatureKind::Traversal, 14.0, 14.0),
            (FeatureKind::Length, 10.0, 10.0),
            (FeatureKind::Serialised, 18.0, 18.0),
            (FeatureKind::Injection, 16.0, 16.0),
            (FeatureKind::Encoding, 10.0, 10.0),
            (FeatureKind::Binary, 10.0, 10.0),
            (FeatureKind::HeaderAnomaly, 10.0, 10.0),
            (FeatureKind::ProtocolViolation, 8.0, 8.0),
        ]
        .into_iter()
        .map(|(k, w, c)| (k, WeightCap { weight: w, cap: c }))
        .collect();
        Self {
            version: SCORING_VERSION,
            max_total: 100.0,
            queue_threshold: 60.0,
            pre_auth: 8.0,
            edge_device: 4.0,
            miss: 10.0,
            unvalidated_class_rule: 5.0,
            unknown_route: 3.0,
            no_signature: 6.0,
            features,
            features_cap: 36.0,
            unscanned_floor: 36.0,
            rarity: 8.0,
            rarity_saturation: 1_000,
            few_sources: 6.0,
            few_sources_max: 3,
            focused_source: 10.0,
            breadth_saturation: 50,
            decoy_spread: 0.1,
            follow_up: FollowUpWeights::default(),
            hands_on_operator_bonus: 5.0,
            targeted_bonus: 8.0,
            discounts: Discounts::default(),
            template_prior_step: 5.0,
            template_prior_min_steps: -6,
            template_prior_max_steps: 4,
            feature_prior_step: 0.1,
            feature_prior_min: 0.5,
            feature_prior_max: 1.5,
        }
    }
}

impl ScoringConfig {
    /// Checks ranges.
    pub fn validate(&self) -> Result<(), crate::NoveltyError> {
        let bad = |m: &str| Err(crate::NoveltyError::Config(m.to_owned()));
        if !(self.max_total.is_finite() && self.max_total > 0.0) {
            return bad("max_total must be positive");
        }
        let d = &self.discounts;
        for f in [
            d.signature_match,
            d.exact_route,
            d.validated_class_rule,
            d.research_scanner,
            d.own_tooling,
            d.commodity_bot,
            d.exploit_sprayer,
        ] {
            if !(0.0..=1.0).contains(&f) {
                return bad("discounts must be within 0..=1");
            }
        }
        if !(self.unscanned_floor.is_finite() && self.unscanned_floor >= 0.0) {
            return bad("unscanned_floor must be zero or more");
        }
        if self.feature_prior_min > self.feature_prior_max || self.feature_prior_min < 0.0 {
            return bad("feature prior bounds");
        }
        if self.template_prior_min_steps > self.template_prior_max_steps {
            return bad("template prior bounds");
        }
        if self.rarity_saturation < 2 || self.breadth_saturation < 2 {
            return bad("saturations must be at least 2");
        }
        Ok(())
    }
}

/// An analyst suppression that matched the observation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SuppressionHit {
    /// Suppression id.
    pub id: String,
    /// Suppression label.
    pub label: String,
    /// Score multiplier.
    pub factor: f64,
}

/// The static inputs of a score (stored with candidate examples, so they can be rescored).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScoreInputs {
    /// Pre-authentication surface.
    pub pre_auth: bool,
    /// Edge-device profile.
    pub edge_device: bool,
    /// How the profile answered.
    pub route: RouteMatch,
    /// Signature ids matched (at most 16 kept).
    pub signatures: Vec<String>,
    /// Source class.
    pub source_class: SourceClass,
    /// Feature results.
    pub features: Vec<FeatureResult>,
    /// Matching analyst suppression.
    pub suppression: Option<SuppressionHit>,
    /// Some of the request was not analysed: it went over a size or count limit.
    #[serde(default)]
    pub truncated: bool,
}

/// The inputs that change over time.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DynamicInputs {
    /// Hits of the template on this product (including this one; at least 1).
    pub template_count: u64,
    /// Distinct sources of the template on this product.
    pub distinct_sources: u64,
    /// Distinct templates the source (median over the candidate's sources) touched.
    pub source_breadth: u64,
    /// Distinct decoys the source touched.
    pub source_decoys: u64,
    /// Follow-up evidence kinds.
    pub follow_ups: Vec<FollowUpKind>,
    /// Analyst template prior, in steps (unclamped sum of active verdicts).
    pub template_prior_steps: i32,
    /// Analyst feature priors, in steps.
    pub feature_prior_steps: BTreeMap<FeatureKind, i32>,
}

/// A scoring signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "signal", content = "feature", rename_all = "snake_case")]
pub enum Signal {
    /// Pre-authentication surface.
    PreAuth,
    /// Edge-device profile.
    EdgeDevice,
    /// Route outcome (miss, unvalidated class rule, unknown).
    Miss,
    /// No signature matched.
    NoSignature,
    /// An exploit-like trait.
    Feature(FeatureKind),
    /// Part of the request was not analysed, and may hold what the other terms miss.
    Unscanned,
    /// Template rarity on the product.
    Rarity,
    /// Few distinct sources sent it.
    FewSources,
    /// The source is narrow, not walking a list.
    FocusedSource,
    /// Follow-up behaviour.
    FollowUp,
    /// Hands-on or targeted source.
    SourceClassBonus,
    /// Analyst prior on the template.
    TemplatePrior,
    /// Discount: a signature matched.
    SignatureDiscount,
    /// Discount: a route or validated class rule answered.
    RouteDiscount,
    /// Discount: scanner, bot or own-tooling source.
    SourceClassDiscount,
    /// Discount: analyst suppression.
    Suppression,
    /// Brings the total down to `max_total`.
    Ceiling,
    /// Brings the total up to zero.
    Floor,
}

/// One term of the breakdown.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Term {
    /// Which signal.
    pub signal: Signal,
    /// The input value (feature strength, factor, count…).
    pub input: f64,
    /// Points added (negative for discounts).
    pub points: f64,
    /// Plain-text detail.
    pub detail: String,
    /// Evidence spans (byte offsets into the raw request).
    pub evidence: Vec<Evidence>,
}

/// A score with its breakdown and explanation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NoveltyScore {
    /// Scoring version.
    pub version: u32,
    /// Sum of the terms' points, within `0..=max_total`.
    pub total: f64,
    /// `total / max_total`, in `0..=1` (the `rshoney.novelty` field of docs/06 §2).
    pub normalised: f64,
    /// Per-signal breakdown, summing to `total`.
    pub terms: Vec<Term>,
    /// All evidence spans, deduplicated (byte offsets into the raw request).
    pub evidence: Vec<Evidence>,
    /// One plain-text paragraph.
    pub explanation: String,
}

/// Evidence spans kept in a score.
const MAX_SCORE_EVIDENCE: usize = 24;

/// The feature multiplier an analyst prior gives.
pub fn feature_multiplier(cfg: &ScoringConfig, steps: i32) -> f64 {
    (1.0 + f64::from(steps) * cfg.feature_prior_step)
        .clamp(cfg.feature_prior_min, cfg.feature_prior_max)
}

/// Computes a score.
pub fn score(cfg: &ScoringConfig, si: &ScoreInputs, dy: &DynamicInputs) -> NoveltyScore {
    let mut terms: Vec<Term> = Vec::new();
    let add = |terms: &mut Vec<Term>,
               signal: Signal,
               input: f64,
               points: f64,
               detail: String,
               evidence: Vec<Evidence>| {
        if points != 0.0 && points.is_finite() {
            terms.push(Term {
                signal,
                input,
                points,
                detail,
                evidence,
            });
        }
    };

    // Surface.
    if si.pre_auth {
        add(
            &mut terms,
            Signal::PreAuth,
            1.0,
            cfg.pre_auth,
            "pre-authentication surface".into(),
            vec![],
        );
        if si.edge_device {
            add(
                &mut terms,
                Signal::EdgeDevice,
                1.0,
                cfg.edge_device,
                "edge device".into(),
                vec![],
            );
        }
    }
    match si.route {
        RouteMatch::Miss => add(
            &mut terms,
            Signal::Miss,
            1.0,
            cfg.miss,
            "miss: no route and no validated class rule answered".into(),
            vec![],
        ),
        RouteMatch::ClassRule { validated: false } => add(
            &mut terms,
            Signal::Miss,
            0.5,
            cfg.unvalidated_class_rule,
            "answered only by an unvalidated class rule".into(),
            vec![],
        ),
        RouteMatch::Unknown => add(
            &mut terms,
            Signal::Miss,
            0.25,
            cfg.unknown_route,
            "route outcome unknown".into(),
            vec![],
        ),
        _ => {}
    }
    if si.signatures.is_empty() {
        add(
            &mut terms,
            Signal::NoSignature,
            1.0,
            cfg.no_signature,
            "no signature matched".into(),
            vec![],
        );
    }

    // Exploit-like traits.
    let mut feats: Vec<(FeatureKind, f64, f64, String, Vec<Evidence>)> = Vec::new();
    for f in &si.features {
        let Some(wc) = cfg.features.get(&f.kind) else {
            continue;
        };
        let steps = dy.feature_prior_steps.get(&f.kind).copied().unwrap_or(0);
        let mult = feature_multiplier(cfg, steps);
        let pts = (wc.weight * f.value * mult).min(wc.cap).max(0.0);
        let mut detail = format!("{} ({})", f.kind.label(), f.labels.join(", "));
        if (mult - 1.0).abs() > 1e-9 {
            detail.push_str(&format!(", analyst prior ×{mult:.2}"));
        }
        feats.push((f.kind, f.value, pts, detail, f.evidence.clone()));
    }
    let fsum: f64 = feats.iter().map(|x| x.2).sum();
    let scale = if fsum > cfg.features_cap && fsum > 0.0 {
        cfg.features_cap / fsum
    } else {
        1.0
    };
    for (kind, value, pts, mut detail, ev) in feats {
        if scale < 1.0 {
            detail.push_str(", scaled to the feature group cap");
        }
        add(
            &mut terms,
            Signal::Feature(kind),
            value,
            pts * scale,
            detail,
            ev,
        );
    }

    // What was not analysed counts for as much as traits can: padding must not pay.
    let found = if fsum > 0.0 { fsum * scale } else { 0.0 };
    if si.truncated && cfg.unscanned_floor > found {
        add(
            &mut terms,
            Signal::Unscanned,
            1.0,
            cfg.unscanned_floor - found,
            "part of the request was not analysed (size or count limits)".into(),
            vec![],
        );
    }

    // Rarity and source behaviour.
    let count = dy.template_count.max(1);
    let sat = (cfg.rarity_saturation.max(2) as f64).ln();
    let rarity = 1.0 - ((count as f64).ln() / sat).min(1.0);
    add(
        &mut terms,
        Signal::Rarity,
        count as f64,
        cfg.rarity * rarity,
        format!("template seen {count} time(s) on this product"),
        vec![],
    );
    let d = dy.distinct_sources.max(1);
    let few = if d <= cfg.few_sources_max {
        1.0
    } else {
        cfg.few_sources_max as f64 / d as f64
    };
    add(
        &mut terms,
        Signal::FewSources,
        d as f64,
        cfg.few_sources * few,
        format!("{d} distinct source(s)"),
        vec![],
    );
    let t = dy.source_breadth.max(1);
    let bsat = (cfg.breadth_saturation.max(2) as f64).ln();
    let focus = 1.0 - ((t as f64).ln() / bsat).min(1.0);
    let spread = 1.0 / (1.0 + cfg.decoy_spread * dy.source_decoys.saturating_sub(1) as f64);
    add(
        &mut terms,
        Signal::FocusedSource,
        t as f64,
        cfg.focused_source * focus * spread,
        format!(
            "source touched {t} distinct template(s) on {} decoy(s)",
            dy.source_decoys.max(1)
        ),
        vec![],
    );

    // Follow-up behaviour.
    let fw = &cfg.follow_up;
    let mut fpts = 0.0;
    let mut fdesc: Vec<String> = Vec::new();
    let mut seen_kinds = std::collections::BTreeSet::new();
    for k in &dy.follow_ups {
        if !seen_kinds.insert(k.name())
            && !matches!(
                k,
                FollowUpKind::SecondStage {
                    fixed_delay: true,
                    ..
                }
            )
        {
            continue;
        }
        fpts += match k {
            FollowUpKind::PayloadEcho { .. } => fw.payload_echo,
            FollowUpKind::SecondStage { fixed_delay, .. } => {
                fw.second_stage + if *fixed_delay { fw.fixed_delay } else { 0.0 }
            }
            FollowUpKind::ReturnedToCandidate { .. } => fw.returned,
        };
        if fdesc.len() < 4 {
            fdesc.push(k.describe());
        }
    }
    if fpts > 0.0 {
        let capped = fpts.min(fw.cap);
        add(
            &mut terms,
            Signal::FollowUp,
            dy.follow_ups.len() as f64,
            capped,
            fdesc.join("; "),
            vec![],
        );
    }

    match si.source_class {
        SourceClass::HandsOnOperator => add(
            &mut terms,
            Signal::SourceClassBonus,
            1.0,
            cfg.hands_on_operator_bonus,
            "hands-on operator".into(),
            vec![],
        ),
        SourceClass::Targeted => add(
            &mut terms,
            Signal::SourceClassBonus,
            1.0,
            cfg.targeted_bonus,
            "targeted source".into(),
            vec![],
        ),
        _ => {}
    }
    let steps = dy
        .template_prior_steps
        .clamp(cfg.template_prior_min_steps, cfg.template_prior_max_steps);
    if steps != 0 {
        add(
            &mut terms,
            Signal::TemplatePrior,
            f64::from(steps),
            f64::from(steps) * cfg.template_prior_step,
            format!("analyst verdicts on this template ({steps:+} step(s))"),
            vec![],
        );
    }

    // Discounts.
    let mut running: f64 = terms.iter().map(|t| t.points).sum();
    let discount =
        |terms: &mut Vec<Term>, running: &mut f64, signal: Signal, factor: f64, detail: String| {
            if *running > 0.0 && factor < 1.0 {
                let pts = -(1.0 - factor.clamp(0.0, 1.0)) * *running;
                *running += pts;
                terms.push(Term {
                    signal,
                    input: factor,
                    points: pts,
                    detail,
                    evidence: vec![],
                });
            }
        };
    let dc = &cfg.discounts;
    if !si.signatures.is_empty() {
        let names: Vec<&str> = si.signatures.iter().take(3).map(String::as_str).collect();
        discount(
            &mut terms,
            &mut running,
            Signal::SignatureDiscount,
            dc.signature_match,
            format!("known signature matched ({})", names.join(", ")),
        );
    }
    match si.route {
        RouteMatch::Exact | RouteMatch::Parametric => discount(
            &mut terms,
            &mut running,
            Signal::RouteDiscount,
            dc.exact_route,
            "a profile route answered exactly".into(),
        ),
        RouteMatch::ClassRule { validated: true } => discount(
            &mut terms,
            &mut running,
            Signal::RouteDiscount,
            dc.validated_class_rule,
            "a validated class rule answered".into(),
        ),
        _ => {}
    }
    let class_factor = match si.source_class {
        SourceClass::ResearchScanner => Some(dc.research_scanner),
        SourceClass::OwnTooling => Some(dc.own_tooling),
        SourceClass::CommodityBot => Some(dc.commodity_bot),
        SourceClass::ExploitSprayer => Some(dc.exploit_sprayer),
        _ => None,
    };
    if let Some(f) = class_factor {
        discount(
            &mut terms,
            &mut running,
            Signal::SourceClassDiscount,
            f,
            format!("source class {}", si.source_class.name()),
        );
    }
    if let Some(s) = &si.suppression {
        discount(
            &mut terms,
            &mut running,
            Signal::Suppression,
            s.factor,
            format!("analyst suppression {:?}: {}", s.id, s.label),
        );
    }
    if running > cfg.max_total {
        let pts = cfg.max_total - running;
        terms.push(Term {
            signal: Signal::Ceiling,
            input: cfg.max_total,
            points: pts,
            detail: "ceiling".into(),
            evidence: vec![],
        });
    } else if running < 0.0 {
        terms.push(Term {
            signal: Signal::Floor,
            input: 0.0,
            points: -running,
            detail: "floor".into(),
            evidence: vec![],
        });
    }
    let total: f64 = terms.iter().map(|t| t.points).sum();
    let total = if total.abs() < 1e-9 { 0.0 } else { total };
    let mut evidence: Vec<Evidence> = Vec::new();
    for t in &terms {
        for e in &t.evidence {
            if evidence.len() < MAX_SCORE_EVIDENCE
                && !evidence
                    .iter()
                    .any(|x| x.span == e.span && x.label == e.label)
            {
                evidence.push(e.clone());
            }
        }
    }
    let explanation = explain(cfg, total, &terms, dy);
    NoveltyScore {
        version: cfg.version,
        total,
        normalised: (total / cfg.max_total).clamp(0.0, 1.0),
        terms,
        evidence,
        explanation,
    }
}

/// One paragraph built from the terms.
fn explain(cfg: &ScoringConfig, total: f64, terms: &[Term], dy: &DynamicInputs) -> String {
    let mut up: Vec<String> = Vec::new();
    let mut down: Vec<String> = Vec::new();
    for t in terms {
        match t.signal {
            Signal::Ceiling | Signal::Floor => continue,
            _ => {}
        }
        let mut s = t.detail.clone();
        if let Some(e) = t.evidence.first() {
            s.push_str(&format!(
                " at bytes {}–{} in the {} (`{}`)",
                e.span.start,
                e.span.end,
                e.field.label(),
                e.excerpt
            ));
        }
        if t.points >= 0.0 {
            up.push(format!("{s} (+{:.1})", t.points));
        } else {
            down.push(format!("{s} ({:.1})", t.points));
        }
    }
    let mut out = format!("Novelty {total:.1}/{:.0}.", cfg.max_total);
    if !up.is_empty() {
        out.push_str(" Raised by: ");
        out.push_str(&up.join("; "));
        out.push('.');
    }
    if !down.is_empty() {
        out.push_str(" Lowered by: ");
        out.push_str(&down.join("; "));
        out.push('.');
    }
    out.push_str(&format!(
        " Seen {} time(s) from {} source(s); the most focused source touched {} template(s).",
        dy.template_count.max(1),
        dy.distinct_sources.max(1),
        dy.source_breadth.max(1)
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::span::{Field, Span};

    fn feature(kind: FeatureKind, value: f64) -> FeatureResult {
        FeatureResult {
            kind,
            value,
            labels: vec!["x".into()],
            evidence: vec![Evidence {
                span: Span::new(4, 9),
                field: Field::Path,
                label: "x".into(),
                excerpt: "abcde".into(),
            }],
        }
    }

    fn inputs() -> ScoreInputs {
        ScoreInputs {
            pre_auth: true,
            edge_device: true,
            route: RouteMatch::Miss,
            signatures: vec![],
            source_class: SourceClass::Unknown,
            features: vec![
                feature(FeatureKind::Traversal, 0.8),
                feature(FeatureKind::Injection, 0.9),
            ],
            suppression: None,
            truncated: false,
        }
    }

    fn dynamic() -> DynamicInputs {
        DynamicInputs {
            template_count: 1,
            distinct_sources: 1,
            source_breadth: 1,
            source_decoys: 1,
            ..Default::default()
        }
    }

    fn sums(s: &NoveltyScore) {
        let sum: f64 = s.terms.iter().map(|t| t.points).sum();
        assert!((sum - s.total).abs() < 1e-9, "{sum} vs {}", s.total);
        assert!(s.total >= -1e-9 && s.total <= 100.0 + 1e-9);
    }

    #[test]
    fn breakdown_sums_and_explains() {
        let cfg = ScoringConfig::default();
        let s = score(&cfg, &inputs(), &dynamic());
        sums(&s);
        assert!(s.total > cfg.queue_threshold, "{}", s.explanation);
        assert!(s.explanation.contains("pre-authentication"));
        assert!(s.explanation.contains("bytes 4–9"));
        assert_eq!(s.evidence.len(), 1);
    }

    #[test]
    fn discounts_and_suppression() {
        let cfg = ScoringConfig::default();
        let base = score(&cfg, &inputs(), &dynamic()).total;
        let mut si = inputs();
        si.signatures = vec!["vp-1".into()];
        let sig = score(&cfg, &si, &dynamic());
        sums(&sig);
        assert!(sig.total < base * 0.3);
        let mut si = inputs();
        si.route = RouteMatch::Exact;
        assert!(score(&cfg, &si, &dynamic()).total < base);
        let mut si = inputs();
        si.source_class = SourceClass::OwnTooling;
        let own = score(&cfg, &si, &dynamic());
        sums(&own);
        assert!(own.total.abs() < 1e-9);
        let mut si = inputs();
        si.suppression = Some(SuppressionHit {
            id: "s1".into(),
            label: "scanner X".into(),
            factor: 0.1,
        });
        assert!(score(&cfg, &si, &dynamic()).total < base * 0.2);
    }

    #[test]
    fn scanner_population_scores_low() {
        let cfg = ScoringConfig::default();
        let dy = DynamicInputs {
            template_count: 5000,
            distinct_sources: 400,
            source_breadth: 300,
            source_decoys: 40,
            ..Default::default()
        };
        let s = score(&cfg, &inputs(), &dy);
        let op = score(&cfg, &inputs(), &dynamic());
        assert!(op.total - s.total > 20.0, "{} vs {}", op.total, s.total);
    }

    #[test]
    fn ceiling_floor_and_priors() {
        let cfg = ScoringConfig {
            max_total: 30.0,
            ..ScoringConfig::default()
        };
        let s = score(&cfg, &inputs(), &dynamic());
        sums(&s);
        assert!((s.total - 30.0).abs() < 1e-9);
        assert!(s.terms.iter().any(|t| t.signal == Signal::Ceiling));
        let cfg = ScoringConfig::default();
        let mut dy = dynamic();
        dy.template_prior_steps = -100;
        let mut si = inputs();
        si.features.clear();
        si.pre_auth = false;
        si.route = RouteMatch::Exact;
        si.signatures = vec!["x".into()];
        let s = score(&cfg, &si, &dy);
        sums(&s);
        assert!(s.total >= 0.0);
        let mut dy = dynamic();
        dy.feature_prior_steps.insert(FeatureKind::Traversal, 3);
        let up = score(&cfg, &inputs(), &dy);
        assert!(up.terms.iter().any(|t| t.detail.contains("analyst prior")));
    }

    #[test]
    fn config_round_trip_and_validation() {
        let cfg = ScoringConfig::default();
        let json = serde_json::to_string(&cfg).unwrap();
        let back: ScoringConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cfg);
        assert!(cfg.validate().is_ok());
        let mut bad = cfg.clone();
        bad.discounts.signature_match = 2.0;
        assert!(bad.validate().is_err());
    }
}
