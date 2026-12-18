//! Combining sources into one attribution (docs/06 §4.3).
//!
//! **Precedence** (highest first): `pack_signature` (a vuln pack's own signature matched on
//! the pack's route: certain) > `signature` > `ids` > `scanner_template` > `pack_route`
//! (the pack's route answered but none of its signatures matched).
//!
//! **Confidence** of one finding (one vulnerability, or one rule when nothing names a
//! vulnerability):
//! * any `pack_signature` contribution → `1.0`, `certain = true`;
//! * otherwise, within each source kind take the highest contribution confidence (several
//!   rules of one kind are not independent evidence), then combine kinds as independent
//!   evidence: `1 − Π(1 − c_kind)`, capped at `max_uncertain_confidence`.
//!
//! **Stage, product**: from the highest-precedence contribution that names one; among equals,
//! the furthest stage. **Techniques, tools, references**: union, highest precedence first.
//!
//! Every contribution is kept in [`Attribution::contributions`]; each finding lists the
//! indexes of the contributions behind it.

use serde::{Deserialize, Serialize};

use crate::session::StepEvidence;
use crate::stage::Stage;

/// Where a contribution comes from, in ascending precedence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// The decoy's route annotation names a known vuln pack, but none of the pack's
    /// signatures matched (a variant the pack signature does not cover, or a benign request
    /// to the vulnerable route).
    PackRoute,
    /// Request shape of a public scanner template.
    ScannerTemplate,
    /// Network intrusion-detection alert.
    Ids,
    /// Library signature.
    Signature,
    /// A vuln pack's own signature matched on that pack's route.
    PackSignature,
    /// Tool library indicator (tools only; never a vulnerability).
    ToolLibrary,
}

impl SourceKind {
    /// Serialised name.
    pub fn as_str(self) -> &'static str {
        match self {
            SourceKind::PackRoute => "pack_route",
            SourceKind::ScannerTemplate => "scanner_template",
            SourceKind::Ids => "ids",
            SourceKind::Signature => "signature",
            SourceKind::PackSignature => "pack_signature",
            SourceKind::ToolLibrary => "tool_library",
        }
    }
}

/// One piece of evidence from one source.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Contribution {
    /// Source kind.
    pub source: SourceKind,
    /// Identifier within the source: signature id, `gid:sid:rev`, template id, pack id.
    pub id: String,
    /// Human title (signature title, alert message, template name).
    pub title: Option<String>,
    /// Vulnerability identifiers claimed.
    pub vulns: Vec<String>,
    /// Product claimed.
    pub product: Option<String>,
    /// Stage claimed.
    pub stage: Option<Stage>,
    /// Tool claimed.
    pub tool: Option<String>,
    /// ATT&CK techniques claimed.
    pub techniques: Vec<String>,
    /// Confidence of this contribution alone.
    pub confidence: f64,
    /// References.
    pub references: Vec<String>,
    /// Why it was produced, in words.
    pub evidence: Vec<String>,
    /// For multi-step signatures, the observations that satisfied each step.
    pub sequence: Vec<StepEvidence>,
}

impl Contribution {
    pub(crate) fn new(source: SourceKind, id: impl Into<String>, confidence: f64) -> Self {
        Self {
            source,
            id: id.into(),
            title: None,
            vulns: Vec::new(),
            product: None,
            stage: None,
            tool: None,
            techniques: Vec::new(),
            confidence,
            references: Vec::new(),
            evidence: Vec::new(),
            sequence: Vec::new(),
        }
    }

    /// `source:id`.
    pub fn label(&self) -> String {
        format!("{}:{}", self.source.as_str(), self.id)
    }
}

/// The combined view of one vulnerability (or one rule when nothing names a vulnerability).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// The vulnerability identifier, or `source:id` of the rule.
    pub key: String,
    /// The vulnerability identifier, when there is one.
    pub vuln: Option<String>,
    /// Product.
    pub product: Option<String>,
    /// Whether the product matches the decoy's product (case-insensitive); `None` when
    /// either is unknown.
    pub product_matches_decoy: Option<bool>,
    /// Stage.
    pub stage: Option<Stage>,
    /// ATT&CK techniques.
    pub techniques: Vec<String>,
    /// Tools named by contributions.
    pub tools: Vec<String>,
    /// Combined confidence.
    pub confidence: f64,
    /// Set when a vuln pack's own signature matched on its route.
    pub certain: bool,
    /// Highest-precedence source behind the finding.
    pub best_source: SourceKind,
    /// Indexes into [`Attribution::contributions`].
    pub contributions: Vec<usize>,
    /// References.
    pub references: Vec<String>,
}

/// A tool identified for the observation's session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolAttribution {
    /// Tool identifier.
    pub id: String,
    /// Display name, when the tool library knows it.
    pub name: Option<String>,
    /// Kind, when known.
    pub kind: Option<String>,
    /// Combined confidence.
    pub confidence: f64,
    /// Matched tool-library indicators (`indicator id`), and signatures naming the tool
    /// (`signature:<id>`).
    pub evidence: Vec<String>,
}

/// The result for one observation.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Attribution {
    /// Vulnerabilities of findings at or above the report threshold, most confident first.
    pub vulns: Vec<String>,
    /// Stage of the primary finding.
    pub stage: Option<Stage>,
    /// Product of the primary finding.
    pub product: Option<String>,
    /// Techniques of reported findings (union).
    pub techniques: Vec<String>,
    /// Most confident tool, if any.
    pub tool: Option<String>,
    /// Confidence of the primary finding (0 when there is none).
    pub confidence: f64,
    /// Key of the primary finding.
    pub primary: Option<String>,
    /// All findings, primary first.
    pub findings: Vec<Finding>,
    /// Tools, most confident first.
    pub tools: Vec<ToolAttribution>,
    /// Every contribution, in production order.
    pub contributions: Vec<Contribution>,
    /// Notes about truncation or degraded inputs.
    pub notes: Vec<String>,
    /// Furthest stage of the session after this observation (stateful attribution only).
    pub session_furthest_stage: Option<Stage>,
}

/// Confidence arithmetic settings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CombineConfig {
    /// Ceiling for findings that are not certain.
    pub max_uncertain_confidence: f64,
    /// Findings below this are kept in `findings` but left out of `vulns` and `techniques`.
    pub min_report_confidence: f64,
    /// Confidence of a `pack_route` contribution.
    pub pack_route_confidence: f64,
    /// Confidence of a certain finding (a vuln-pack signature on a route annotated with its
    /// pack). Default [`crate::defaults::CERTAIN_CONFIDENCE`].
    pub certain_confidence: f64,
}

impl Default for CombineConfig {
    fn default() -> Self {
        Self {
            max_uncertain_confidence: crate::defaults::MAX_UNCERTAIN_CONFIDENCE,
            min_report_confidence: crate::defaults::MIN_REPORT_CONFIDENCE,
            pack_route_confidence: crate::defaults::PACK_ROUTE_CONFIDENCE,
            certain_confidence: crate::defaults::CERTAIN_CONFIDENCE,
        }
    }
}

fn push_unique(v: &mut Vec<String>, s: &str) {
    if !v.iter().any(|x| x == s) {
        v.push(s.to_owned());
    }
}

/// Noisy-OR over the best confidence per source kind.
pub(crate) fn combine_kinds(items: &[(SourceKind, f64)], cap: f64) -> f64 {
    let mut best: Vec<(SourceKind, f64)> = Vec::new();
    for (k, c) in items {
        let c = if c.is_finite() {
            c.clamp(0.0, 1.0)
        } else {
            0.0
        };
        match best.iter_mut().find(|(bk, _)| bk == k) {
            Some((_, bc)) => {
                if c > *bc {
                    *bc = c;
                }
            }
            None => best.push((*k, c)),
        }
    }
    let miss: f64 = best.iter().map(|(_, c)| 1.0 - c).product();
    (1.0 - miss).clamp(0.0, cap)
}

/// Combines contributions into findings and the top-level summary.
pub(crate) fn combine(
    contributions: Vec<Contribution>,
    tools: Vec<ToolAttribution>,
    decoy_product: Option<&str>,
    cfg: &CombineConfig,
) -> Attribution {
    // Group contribution indexes by finding key.
    let mut groups: Vec<(String, Option<String>, Vec<usize>)> = Vec::new();
    for (i, c) in contributions.iter().enumerate() {
        if c.source == SourceKind::ToolLibrary {
            continue;
        }
        let keys: Vec<(String, Option<String>)> = if c.vulns.is_empty() {
            vec![(c.label(), None)]
        } else {
            c.vulns
                .iter()
                .map(|v| (v.clone(), Some(v.clone())))
                .collect()
        };
        for (key, vuln) in keys {
            match groups.iter_mut().find(|(k, _, _)| *k == key) {
                Some((_, _, idx)) => idx.push(i),
                None => groups.push((key, vuln, vec![i])),
            }
        }
    }
    let mut findings: Vec<Finding> = groups
        .into_iter()
        .filter_map(|(key, vuln, mut idx)| {
            idx.sort_by(|a, b| {
                let ca = contributions.get(*a);
                let cb = contributions.get(*b);
                cb.map(|c| (c.source, ordered(c.confidence)))
                    .cmp(&ca.map(|c| (c.source, ordered(c.confidence))))
            });
            let members: Vec<&Contribution> =
                idx.iter().filter_map(|i| contributions.get(*i)).collect();
            let best = members.first()?;
            let certain = members
                .iter()
                .any(|c| c.source == SourceKind::PackSignature);
            let confidence = if certain {
                cfg.certain_confidence.clamp(0.0, 1.0)
            } else {
                let items: Vec<(SourceKind, f64)> =
                    members.iter().map(|c| (c.source, c.confidence)).collect();
                combine_kinds(&items, cfg.max_uncertain_confidence)
            };
            let stage = members
                .iter()
                .filter(|c| c.stage.is_some())
                .max_by_key(|c| (c.source, c.stage))
                .and_then(|c| c.stage);
            let product = members.iter().find_map(|c| c.product.clone());
            let product_matches_decoy = match (&product, decoy_product) {
                (Some(p), Some(d)) => Some(p.trim().eq_ignore_ascii_case(d.trim())),
                _ => None,
            };
            let mut techniques = Vec::new();
            let mut tools_named = Vec::new();
            let mut references = Vec::new();
            for c in &members {
                for t in &c.techniques {
                    push_unique(&mut techniques, t);
                }
                if let Some(t) = &c.tool {
                    push_unique(&mut tools_named, t);
                }
                for r in &c.references {
                    push_unique(&mut references, r);
                }
            }
            Some(Finding {
                key,
                vuln,
                product,
                product_matches_decoy,
                stage,
                techniques,
                tools: tools_named,
                confidence,
                certain,
                best_source: best.source,
                contributions: idx,
                references,
            })
        })
        .collect();
    findings.sort_by(|a, b| {
        (
            b.certain,
            ordered(b.confidence),
            b.best_source,
            b.stage,
            b.vuln.is_some(),
        )
            .cmp(&(
                a.certain,
                ordered(a.confidence),
                a.best_source,
                a.stage,
                a.vuln.is_some(),
            ))
            .then_with(|| a.key.cmp(&b.key))
    });
    let mut out = Attribution {
        findings,
        tools,
        ..Attribution::default()
    };
    if let Some(p) = out.findings.first() {
        out.primary = Some(p.key.clone());
        out.stage = p.stage;
        out.product = p.product.clone();
        out.confidence = p.confidence;
    }
    for f in &out.findings {
        if f.confidence < cfg.min_report_confidence {
            continue;
        }
        if let Some(v) = &f.vuln {
            push_unique(&mut out.vulns, v);
        }
        for t in &f.techniques {
            push_unique(&mut out.techniques, t);
        }
    }
    out.tool = out.tools.first().map(|t| t.id.clone());
    out.contributions = contributions;
    out
}

/// Total order key for confidences (finite values in [0, 1]).
fn ordered(c: f64) -> u64 {
    if c.is_finite() {
        (c.clamp(0.0, 1.0) * 1_000_000.0).round() as u64
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(
        source: SourceKind,
        id: &str,
        vulns: &[&str],
        conf: f64,
        stage: Option<Stage>,
    ) -> Contribution {
        let mut x = Contribution::new(source, id, conf);
        x.vulns = vulns.iter().map(|s| (*s).to_owned()).collect();
        x.stage = stage;
        x
    }

    #[test]
    fn noisy_or_across_kinds_max_within_kind() {
        let v = combine_kinds(
            &[
                (SourceKind::ScannerTemplate, 0.5),
                (SourceKind::ScannerTemplate, 0.5),
                (SourceKind::Ids, 0.6),
            ],
            0.99,
        );
        assert!((v - 0.8).abs() < 1e-9, "{v}");
        assert_eq!(combine_kinds(&[(SourceKind::Ids, 1.0)], 0.99), 0.99);
    }

    #[test]
    fn precedence_and_certainty() {
        let a = combine(
            vec![
                c(
                    SourceKind::ScannerTemplate,
                    "t1",
                    &["CVE-1"],
                    0.5,
                    Some(Stage::Check),
                ),
                c(
                    SourceKind::PackSignature,
                    "s1",
                    &["CVE-1"],
                    0.7,
                    Some(Stage::Trigger),
                ),
                c(SourceKind::Ids, "1:2:3", &["CVE-2"], 0.6, None),
            ],
            vec![],
            None,
            &CombineConfig::default(),
        );
        assert_eq!(a.primary.as_deref(), Some("CVE-1"));
        assert_eq!(a.confidence, 1.0);
        assert_eq!(a.stage, Some(Stage::Trigger));
        assert!(a.findings[0].certain);
        assert_eq!(a.findings[0].best_source, SourceKind::PackSignature);
        assert_eq!(a.vulns, vec!["CVE-1".to_owned(), "CVE-2".to_owned()]);
        assert_eq!(a.contributions.len(), 3);
    }

    #[test]
    fn higher_precedence_stage_wins_over_further_lower_stage() {
        let a = combine(
            vec![
                c(
                    SourceKind::ScannerTemplate,
                    "t",
                    &["CVE-1"],
                    0.5,
                    Some(Stage::Execution),
                ),
                c(
                    SourceKind::Signature,
                    "s",
                    &["CVE-1"],
                    0.8,
                    Some(Stage::Trigger),
                ),
            ],
            vec![],
            None,
            &CombineConfig::default(),
        );
        assert_eq!(a.stage, Some(Stage::Trigger));
        assert!((a.confidence - 0.9).abs() < 1e-9);
    }
}
