//! Fidelity score and release gate (docs/03 §10).
//!
//! The gate is the conjunction of the measured checks; the score is a weighted summary for
//! trend tracking only. A check that was not measured never passes the gate: the verdict is
//! then `incomplete` unless the configuration explicitly waives it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::differ::DiffReport;
use crate::tools::ToolParityReport;

/// Schema identifier.
pub const SCORE_SCHEMA: &str = "rsh-lab/score@1";

/// Gate thresholds and weights. Deserialisable from YAML or JSON; every field has a default
/// equal to the docs/03 §10 gate.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GateConfig {
    /// Minimum ratio of probes with byte parity (1.0 = 100 %).
    pub byte_parity_min: f64,
    /// Minimum ratio of tools with verdict parity.
    pub tool_parity_min: f64,
    /// Checks that may be absent without making the verdict `incomplete`
    /// (`tools`, `timing`, `fingerprints`, `detectors`, `consistency`).
    pub waive: Vec<String>,
    /// Weights of the summary score per component.
    pub weights: BTreeMap<String, f64>,
}

impl Default for GateConfig {
    fn default() -> Self {
        let weights = [("bytes", 0.6), ("tools", 0.3), ("timing", 0.1)]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect();
        Self {
            byte_parity_min: 1.0,
            tool_parity_min: 1.0,
            waive: Vec::new(),
            weights,
        }
    }
}

/// State of one gate component.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ComponentState {
    Passed,
    Failed,
    NotMeasured,
    Waived,
}

/// One gate component.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Component {
    pub name: String,
    pub state: ComponentState,
    /// 0.0–1.0 when measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<f64>,
    pub detail: String,
}

/// Overall verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GateVerdict {
    Pass,
    Fail,
    /// Nothing failed but a required component was not measured.
    Incomplete,
}

/// The score document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScoreReport {
    pub schema: String,
    pub tool: String,
    pub verdict: GateVerdict,
    /// Weighted mean of the measured components (0–100), for trends only.
    pub score: f64,
    pub components: Vec<Component>,
    pub gate: GateConfig,
}

fn state(passed: bool) -> ComponentState {
    if passed {
        ComponentState::Passed
    } else {
        ComponentState::Failed
    }
}

/// Optional measurements beyond bytes, tools and timing.
#[derive(Clone, Copy, Debug, Default)]
pub struct Measured<'a> {
    pub fingerprints: Option<&'a crate::fingerprints::FingerprintReport>,
    pub consistency: Option<&'a crate::fingerprints::ConsistencyReport>,
}

/// Computes the gate verdict and score.
pub fn score(
    diff: &DiffReport,
    tools: Option<&ToolParityReport>,
    gate: &GateConfig,
) -> ScoreReport {
    score_with(diff, tools, Measured::default(), gate)
}

/// [`score`] with fingerprint and consistency reports: each measured one is a component that
/// passes when every item does (an empty report is not a measurement).
pub fn score_with(
    diff: &DiffReport,
    tools: Option<&ToolParityReport>,
    extra: Measured<'_>,
    gate: &GateConfig,
) -> ScoreReport {
    let mut components = Vec::new();
    let bp = diff.byte_parity;
    let bytes_ok = diff.reference_ok && bp.total > 0 && bp.ratio >= gate.byte_parity_min;
    components.push(Component {
        name: "bytes".into(),
        state: state(bytes_ok),
        value: Some(bp.ratio),
        threshold: Some(gate.byte_parity_min),
        detail: if diff.reference_ok {
            format!(
                "{}/{} probes byte-identical after normalisation",
                bp.passed, bp.total
            )
        } else {
            format!(
                "{}/{} probes; the reference analysis has unexplained issues",
                bp.passed, bp.total
            )
        },
    });
    components.push(match tools {
        Some(t) if t.total > 0 => {
            let ratio = t.passed as f64 / t.total as f64;
            Component {
                name: "tools".into(),
                state: state(ratio >= gate.tool_parity_min),
                value: Some(ratio),
                threshold: Some(gate.tool_parity_min),
                detail: format!("{}/{} tools report the same verdict", t.passed, t.total),
            }
        }
        _ => Component {
            name: "tools".into(),
            state: ComponentState::NotMeasured,
            value: None,
            threshold: Some(gate.tool_parity_min),
            detail: "no tool-parity report".into(),
        },
    });
    let measured: Vec<_> = diff.timing.iter().filter(|t| t.passed.is_some()).collect();
    let ok = measured.iter().filter(|t| t.passed == Some(true)).count();
    components.push(match diff.timing_passed {
        Some(p) => Component {
            name: "timing".into(),
            state: state(p),
            value: Some(ok as f64 / measured.len().max(1) as f64),
            threshold: Some(1.0),
            detail: format!(
                "{ok}/{} route classes pass the KS test ({} without enough samples)",
                measured.len(),
                diff.timing.len() - measured.len()
            ),
        },
        None => Component {
            name: "timing".into(),
            state: ComponentState::NotMeasured,
            value: None,
            threshold: None,
            detail: if diff.timing_skipped {
                "response times were not compared".into()
            } else {
                "not enough samples in any route class".into()
            },
        },
    });
    let ratio = |p: usize, t: usize| p as f64 / t.max(1) as f64;
    components.push(match extra.fingerprints {
        Some(f) if f.checked > 0 => Component {
            name: "fingerprints".into(),
            state: state(f.passed == f.checked),
            value: Some(ratio(f.passed, f.checked)),
            threshold: Some(1.0),
            detail: format!(
                "{}/{} probe fingerprints equal ({})",
                f.passed,
                f.checked,
                f.kinds.join(", ")
            ),
        },
        _ => Component {
            name: "fingerprints".into(),
            state: ComponentState::NotMeasured,
            value: None,
            threshold: None,
            detail: "no fingerprint report (rsh-lab fingerprints)".into(),
        },
    });
    components.push(Component {
        name: "detectors".into(),
        state: ComponentState::NotMeasured,
        value: None,
        threshold: None,
        detail: "honeypot detectors are not run by rsh-lab".into(),
    });
    components.push(match extra.consistency {
        Some(c) if c.checked > 0 => Component {
            name: "consistency".into(),
            state: state(c.passed == c.checked),
            value: Some(ratio(c.passed, c.checked)),
            threshold: Some(1.0),
            detail: format!("{}/{} cross-service relations kept", c.passed, c.checked),
        },
        _ => Component {
            name: "consistency".into(),
            state: ComponentState::NotMeasured,
            value: None,
            threshold: None,
            detail: "no consistency report, or no relation between services (rsh-lab fingerprints)"
                .into(),
        },
    });
    for c in &mut components {
        if c.state == ComponentState::NotMeasured && gate.waive.contains(&c.name) {
            c.state = ComponentState::Waived;
        }
    }
    let verdict = if components.iter().any(|c| c.state == ComponentState::Failed) {
        GateVerdict::Fail
    } else if components
        .iter()
        .any(|c| c.state == ComponentState::NotMeasured)
    {
        GateVerdict::Incomplete
    } else {
        GateVerdict::Pass
    };
    let (mut num, mut den) = (0.0, 0.0);
    for c in &components {
        if let (Some(v), Some(w)) = (c.value, gate.weights.get(&c.name)) {
            num += v * w;
            den += w;
        }
    }
    ScoreReport {
        schema: SCORE_SCHEMA.into(),
        tool: format!("rsh-lab {}", env!("CARGO_PKG_VERSION")),
        verdict,
        score: if den > 0.0 {
            (num / den * 1000.0).round() / 10.0
        } else {
            0.0
        },
        components,
        gate: gate.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::model::CorpusRef;
    use crate::differ::{Parity, TimingClass};

    fn diff_report(passed: usize, total: usize, timing: Option<bool>) -> DiffReport {
        DiffReport {
            schema: crate::differ::DIFF_SCHEMA.into(),
            tool: String::new(),
            corpus: CorpusRef {
                set: "s".into(),
                version: 1,
                sha256: "x".into(),
                held_out: false,
            },
            reference: vec![],
            reference_ok: true,
            candidate: vec![],
            byte_parity: Parity {
                passed,
                failed: total - passed,
                total,
                ratio: passed as f64 / total as f64,
            },
            probes: vec![],
            timing: vec![TimingClass {
                class: "c".into(),
                reference_n: 5,
                candidate_n: 5,
                reference_median_us: 1,
                candidate_median_us: 1,
                ks_d: Some(0.1),
                p_value: Some(0.9),
                test: "ks-exact".into(),
                p_adjusted: Some(0.9),
                min_p: None,
                critical_d: None,
                passed: timing,
            }],
            timing_passed: timing,
            timing_procedure: None,
            timing_skipped: false,
        }
    }

    #[test]
    fn verdicts() {
        let tools = ToolParityReport {
            schema: crate::tools::TOOLS_SCHEMA.into(),
            passed: 2,
            total: 2,
            tools: vec![],
        };
        let all = GateConfig {
            waive: vec![
                "fingerprints".into(),
                "detectors".into(),
                "consistency".into(),
            ],
            ..GateConfig::default()
        };
        let r = score(&diff_report(4, 4, Some(true)), Some(&tools), &all);
        assert_eq!(r.verdict, GateVerdict::Pass);
        assert_eq!(r.score, 100.0);
        let r = score(&diff_report(4, 4, Some(true)), None, &GateConfig::default());
        assert_eq!(r.verdict, GateVerdict::Incomplete);
        let r = score(&diff_report(3, 4, Some(true)), Some(&tools), &all);
        assert_eq!(r.verdict, GateVerdict::Fail);
        assert!((r.score - 85.0).abs() < 0.01, "{}", r.score);
        let r = score(&diff_report(4, 4, Some(false)), Some(&tools), &all);
        assert_eq!(r.verdict, GateVerdict::Fail);
        let cfg: GateConfig =
            serde_yaml_ng::from_str("waive: [tools]\nbyte_parity_min: 0.9\n").unwrap();
        assert_eq!(cfg.byte_parity_min, 0.9);
        assert!(serde_yaml_ng::from_str::<GateConfig>("bogus: 1\n").is_err());
    }
}
