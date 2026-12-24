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

/// Request forms (`routes[].forms` of the bundle).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FormsConfig {
    /// A route answers only the request forms (version, `Connection`, `Host`, `Expect`, body
    /// framing and size) it was captured with; anything else is a miss. Turning it off lets a
    /// route answer requests nobody captured, with the status and connection handling of the
    /// ones that were.
    pub enabled: bool,
    /// Upper bounds of the body size classes of a form, ascending: declared lengths in one
    /// class are one form.
    pub body_classes: Vec<u64>,
}

impl Default for FormsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            body_classes: vec![0, 1024, 65_536, 1_048_576, 16_777_216, 1_073_741_824],
        }
    }
}

/// Answers the compiler derives from how the reference changes its answers between request
/// forms (FORMATS.md §6, "derived routes").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeriveConfig {
    /// Answer forms nobody captured where the captured pairs of a class of resource agree on
    /// the change, and the directory redirect and conditional answers captures show. Needs
    /// `forms.enabled`.
    pub enabled: bool,
    /// Different resources that must show a change before it is applied (at least 2).
    pub min_pairs: usize,
    /// Redirect a directory asked without its final slash.
    pub directories: bool,
    /// Answer a conditional request that quotes the validator a file was sent with.
    pub conditional: bool,
    /// Learn which spellings of a target the reference treats as one (`canonical` of the
    /// profile).
    pub canonical: bool,
}

impl Default for DeriveConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_pairs: 2,
            directories: true,
            conditional: true,
            canonical: true,
        }
    }
}

/// What the product answers to a miss: the persona's rule, chosen by whoever configures it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MissConfig {
    /// `<set>/<probe>`: the route compiled from that probe's first request answers a miss
    /// (`miss.fallback` of the profile; a `HEAD` gets the head alone). Absent: a miss is not
    /// answered.
    pub answer: Option<String>,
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
    /// Share of the held-out probes the profile must answer like the reference; 0: not asked.
    pub held_out_parity: f64,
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
            held_out_parity: 1.0,
        }
    }
}

/// The compiler configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CompilerConfig {
    pub profile: IdentityConfig,
    /// Name of the TLS persona captured for the product (`<product>/<version>` under
    /// `profiles/tls/`), written into the bundle's `https` surface.
    pub tls_persona: Option<String>,
    /// Strings the leftover-literal check accepts in compiled responses although they equal a
    /// reference-specific value (for example a product name that is also a fact).
    pub allow_literals: Vec<String>,
    pub generalise: GeneraliseConfig,
    /// Drop probes that cannot be compiled (reported) instead of failing.
    pub partial: bool,
    /// Compile a form value a probe writes as it is as an echo, where another probe that draws
    /// the field shows that the answer writes it back (FORMATS.md). Off: such a probe is not
    /// compiled.
    pub echo_written_values: bool,
    /// Constant bodies up to this size are written inline; larger ones become blobs.
    pub inline_body_max: usize,
    pub gate: GateThresholds,
    pub forms: FormsConfig,
    pub derive: DeriveConfig,
    pub miss: MissConfig,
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
            tls_persona: None,
            allow_literals: Vec::new(),
            generalise: GeneraliseConfig::default(),
            partial: false,
            echo_written_values: false,
            inline_body_max: 256,
            gate: GateThresholds::default(),
            forms: FormsConfig::default(),
            derive: DeriveConfig::default(),
            miss: MissConfig::default(),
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
        if !self.forms.body_classes.windows(2).all(|w| w[0] < w[1]) {
            return Err(LabError::Invalid(
                "forms.body_classes must be ascending, without repetition".into(),
            ));
        }
        if self.forms.body_classes.len() > 64 {
            return Err(LabError::Invalid(
                "forms.body_classes lists at most 64 bounds".into(),
            ));
        }
        if self.derive.min_pairs < 2 {
            return Err(LabError::Invalid(
                "derive.min_pairs must be at least 2: one capture shows no rule".into(),
            ));
        }
        if self
            .miss
            .answer
            .as_ref()
            .is_some_and(|a| a.split_once('/').is_none())
        {
            return Err(LabError::Invalid(
                "miss.answer names a probe as <set>/<probe>".into(),
            ));
        }
        if self.generalise.min_members < 2 {
            return Err(LabError::Invalid(
                "generalise.min_members must be at least 2 (one trained, one held out)".into(),
            ));
        }
        Ok(())
    }
}
