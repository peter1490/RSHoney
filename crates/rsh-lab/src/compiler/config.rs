//! Compiler configuration (`compiler.yaml`), documented in `FORMATS.md`.

use serde::{Deserialize, Serialize};

use crate::error::LabError;

/// Product identity written to `profile.yaml`. Fields left empty are taken from the reference
/// target definition's `product:` map (`vendor`, `name`, `version`, `build`, `platform`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IdentityConfig {
    /// Profile identifier; default: the reference id.
    pub id: Option<String>,
    pub vendor: Option<String>,
    pub name: Option<String>,
    pub version: Option<String>,
    pub build: Option<String>,
    pub platform: Option<String>,
    /// Capture date `YYYY-MM-DD`; default: the date of the first reference run.
    pub captured: Option<String>,
}

/// Generalisation switches.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeneraliseConfig {
    /// Propose parametric routes for probes of one family that differ in one path segment.
    pub parametric: bool,
    /// Propose class rules for `class:` families.
    pub class_rules: bool,
    /// Share of a family's members held out for validation (0 < h < 1).
    pub holdout: f64,
    /// Smallest family size for a proposal (training plus held-out members).
    pub min_members: usize,
}

impl Default for GeneraliseConfig {
    fn default() -> Self {
        Self {
            parametric: true,
            class_rules: true,
            holdout: 0.34,
            min_members: 3,
        }
    }
}

/// Gate thresholds written to `profile.yaml` (`fidelity_gate`); defaults are docs/03 §10.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GateThresholds {
    pub tool_parity: f64,
    pub byte_parity: f64,
    pub detector_hits: u32,
    pub consistency_contradictions: u32,
    pub fingerprints_equal: bool,
    pub timing_test: bool,
}

impl Default for GateThresholds {
    fn default() -> Self {
        Self {
            tool_parity: 1.0,
            byte_parity: 1.0,
            detector_hits: 0,
            consistency_contradictions: 0,
            fingerprints_equal: true,
            timing_test: true,
        }
    }
}

/// The compiler configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CompilerConfig {
    pub profile: IdentityConfig,
    /// Strings the leftover-literal check accepts in compiled responses although they equal a
    /// reference-specific value (for example a product name that is also a fact).
    pub allow_literals: Vec<String>,
    pub generalise: GeneraliseConfig,
    /// Drop probes that cannot be compiled (reported) instead of failing.
    pub partial: bool,
    /// Constant bodies up to this size are written inline; larger ones become blobs.
    pub inline_body_max: usize,
    pub gate: GateThresholds,
    /// Minimum length of a persona fact value searched by the leftover-literal check.
    pub leftover_min_len: usize,
    /// A server close that comes later than this after the last response (in every run) is
    /// the idle timeout of a kept-alive connection, not a close after that response.
    pub idle_close_ms: u64,
}

impl Default for CompilerConfig {
    fn default() -> Self {
        Self {
            profile: IdentityConfig::default(),
            allow_literals: Vec::new(),
            generalise: GeneraliseConfig::default(),
            partial: false,
            inline_body_max: 256,
            gate: GateThresholds::default(),
            leftover_min_len: 4,
            idle_close_ms: 1000,
        }
    }
}

impl CompilerConfig {
    /// Parses YAML.
    pub fn from_yaml(src: &str) -> Result<Self, LabError> {
        let c: CompilerConfig = serde_yaml_ng::from_str(src)?;
        c.validate()?;
        Ok(c)
    }

    /// Checks ranges.
    pub fn validate(&self) -> Result<(), LabError> {
        let h = self.generalise.holdout;
        if !(h > 0.0 && h < 1.0) {
            return Err(LabError::Invalid(format!(
                "generalise.holdout must be strictly between 0 and 1, got {h}"
            )));
        }
        if self.generalise.min_members < 2 {
            return Err(LabError::Invalid(
                "generalise.min_members must be at least 2 (one trained, one held out)".into(),
            ));
        }
        Ok(())
    }
}
