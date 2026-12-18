//! `stages.novelty`: configuration, file loading and validation at registration.
//!
//! Every marker (traversal, serialisation, injection, encoding, header, length, protocol and
//! follow-up tables), every weight and threshold, and every profile trait comes from a file
//! or this section; none of it is a constant of the stage (rule R1).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rsh_core::Severity;
use rsh_novelty::state::StateSnapshot;
use rsh_novelty::{EngineConfig, MarkerDescriptor, MemoryState};
use serde::{Deserialize, Serialize};

use super::NAME;
use super::verdicts::VerdictFeedConfig;
use crate::error::WorkerError;

/// Largest marker or baseline file read, in bytes.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// The `stages.novelty` section.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NoveltyConfig {
    /// Marker descriptor (`format: rsh-novelty/markers`), YAML or JSON. Without it the stage
    /// passes events through.
    pub markers_file: Option<PathBuf>,
    /// Engine settings: scoring weights and threshold, templating, rarity-state caps,
    /// follow-up windows, candidate queue, HTTP parser caps.
    pub engine: EngineConfig,
    /// Traits of decoy profiles, by profile name (the part of `rshoney.decoy.profile` before
    /// `@`). A profile not listed has neither trait.
    pub profiles: BTreeMap<String, ProfileTraits>,
    /// A long-lived baseline (an rsh-novelty `StateSnapshot`, JSON) read at registration and
    /// layered under every lane's recent state. A baseline in `Services` takes precedence.
    pub baseline_file: Option<PathBuf>,
    /// Bytes of a rebuilt request handed to the engine; longer requests are cut.
    pub max_raw_bytes: usize,
    /// Which findings are raised.
    pub findings: FindingsConfig,
    /// Hand-over of the lanes' rarity deltas to the baseline job (used only when the job
    /// runs: `store.novelty_baseline.enabled`).
    pub deltas: DeltaConfig,
    /// Polling of the analysts' verdicts the API writes for the engine (namespace
    /// `novelty_verdicts`; needs a [`super::NoveltyVerdictStore`] in `Services`).
    #[serde(default)]
    pub verdicts: VerdictFeedConfig,
}

/// How often lanes split their recent rarity state off for the baseline job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeltaConfig {
    /// Least event time between two splits of one lane, in milliseconds (a split happens at
    /// a checkpoint barrier).
    pub interval_ms: u64,
    /// Deltas a lane keeps while the job has not stored them; beyond, it stops splitting
    /// (its local state keeps growing within its caps).
    pub max_pending: usize,
}

impl Default for DeltaConfig {
    fn default() -> Self {
        Self {
            interval_ms: 300_000,
            max_pending: 4,
        }
    }
}

impl Default for NoveltyConfig {
    fn default() -> Self {
        // Lane snapshots carry the whole engine: keep below-threshold seeds small.
        let engine = EngineConfig {
            max_seeds: 1_024,
            seed_raw_bytes: 4 * 1024,
            ..EngineConfig::default()
        };
        Self {
            markers_file: None,
            engine,
            profiles: BTreeMap::new(),
            baseline_file: None,
            max_raw_bytes: 64 * 1024,
            findings: FindingsConfig::default(),
            deltas: DeltaConfig::default(),
            verdicts: VerdictFeedConfig::default(),
        }
    }
}

/// Traits of one decoy profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProfileTraits {
    /// The profile is an edge device (VPN, firewall, gateway).
    pub edge_device: bool,
    /// The profile's surface answers without authentication.
    pub pre_auth: bool,
}

/// Findings policy.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FindingsConfig {
    /// Publish findings on the live feed as well as storing them.
    pub publish: bool,
    /// A finding when a closed candidate is re-raised.
    pub reraised: bool,
    /// A finding when follow-up behaviour is attached to a candidate.
    pub follow_up: bool,
    /// Severity by the request's normalised score.
    pub severity: SeverityBands,
}

impl Default for FindingsConfig {
    fn default() -> Self {
        Self {
            publish: true,
            reraised: true,
            follow_up: true,
            severity: SeverityBands::default(),
        }
    }
}

/// Severity of a novelty finding by normalised score.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SeverityBands {
    /// At or above: `high_severity`.
    pub high_at: f64,
    /// At or above (and below `high_at`): `medium_severity`.
    pub medium_at: f64,
    /// Severity at or above `high_at`.
    pub high_severity: Severity,
    /// Severity between `medium_at` and `high_at`.
    pub medium_severity: Severity,
    /// Severity below `medium_at`.
    pub low_severity: Severity,
}

impl Default for SeverityBands {
    fn default() -> Self {
        Self {
            high_at: 0.85,
            medium_at: 0.7,
            high_severity: Severity::High,
            medium_severity: Severity::Medium,
            low_severity: Severity::Low,
        }
    }
}

impl SeverityBands {
    /// The severity of a normalised score.
    pub fn of(&self, normalised: f64) -> Severity {
        if normalised >= self.high_at {
            self.high_severity
        } else if normalised >= self.medium_at {
            self.medium_severity
        } else {
            self.low_severity
        }
    }
}

/// Everything the lanes share.
pub struct Prepared {
    /// The section.
    pub cfg: NoveltyConfig,
    /// Validated markers; `None` without `markers_file` (pass-through).
    pub markers: Option<MarkerDescriptor>,
    /// Baseline from `baseline_file`.
    pub file_baseline: Option<MemoryState>,
}

fn setup_err(msg: impl Into<String>) -> WorkerError {
    WorkerError::setup(NAME, msg)
}

fn read_bounded(path: &Path, what: &str) -> Result<String, WorkerError> {
    let meta = std::fs::metadata(path)
        .map_err(|e| setup_err(format!("{what} {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(setup_err(format!("{what} {}: not a file", path.display())));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(setup_err(format!(
            "{what} {}: {} bytes, the limit is {MAX_FILE_BYTES}",
            path.display(),
            meta.len()
        )));
    }
    std::fs::read_to_string(path).map_err(|e| setup_err(format!("{what} {}: {e}", path.display())))
}

/// Checks the section's own settings.
pub fn validate(cfg: &NoveltyConfig) -> Result<(), WorkerError> {
    cfg.engine
        .validate()
        .map_err(|e| setup_err(format!("engine: {e}")))?;
    if cfg.max_raw_bytes == 0 || cfg.max_raw_bytes > 4 * 1024 * 1024 {
        return Err(setup_err("max_raw_bytes must be in 1..=4194304"));
    }
    let e = &cfg.engine;
    if e.dedup_window == 0 || e.dedup_window > 1_000_000 {
        return Err(setup_err("engine.dedup_window must be in 1..=1000000"));
    }
    if e.max_seeds > 1_000_000 || e.seed_raw_bytes > 1024 * 1024 {
        return Err(setup_err(
            "engine seeds too large (max_seeds <= 1000000, seed_raw_bytes <= 1048576)",
        ));
    }
    if cfg.deltas.max_pending == 0 || cfg.deltas.max_pending > 64 {
        return Err(setup_err("deltas.max_pending must be in 1..=64"));
    }
    cfg.verdicts.validate().map_err(setup_err)?;
    let s = &cfg.findings.severity;
    let unit = |v: f64| v.is_finite() && (0.0..=1.0).contains(&v);
    if !unit(s.high_at) || !unit(s.medium_at) || s.medium_at > s.high_at {
        return Err(setup_err(
            "findings.severity: 0 <= medium_at <= high_at <= 1 is required",
        ));
    }
    Ok(())
}

/// Checks the markers' work caps: they bound time and memory per request.
fn check_limits(m: &MarkerDescriptor) -> Result<(), WorkerError> {
    let l = &m.limits;
    let max = 16 * 1024 * 1024;
    if l.max_total_scan > max || l.max_field_scan > max || l.max_blob_budget > max {
        return Err(setup_err(format!(
            "markers limits: scans and blob budget must be at most {max} bytes"
        )));
    }
    if l.max_fields > 65_536 || l.max_evidence > 1024 || l.max_blob_runs > 4096 {
        return Err(setup_err(
            "markers limits: max_fields <= 65536, max_evidence <= 1024, max_blob_runs <= 4096",
        ));
    }
    Ok(())
}

/// Loads and validates the marker descriptor and the baseline file.
pub fn prepare(cfg: NoveltyConfig) -> Result<Prepared, WorkerError> {
    validate(&cfg)?;
    let markers = match &cfg.markers_file {
        None => None,
        Some(p) => {
            let text = read_bounded(p, "markers_file")?;
            // YAML is a superset of JSON: one reader for both, comments allowed.
            let m: MarkerDescriptor = serde_yaml_ng::from_str(&text)
                .map_err(|e| setup_err(format!("markers_file {}: {e}", p.display())))?;
            m.validate()
                .map_err(|e| setup_err(format!("markers_file {}: {e}", p.display())))?;
            check_limits(&m)?;
            tracing::info!(
                stage = NAME,
                version = m.version,
                provenance = %m.provenance.chars().take(160).collect::<String>(),
                "novelty markers loaded"
            );
            Some(m)
        }
    };
    let file_baseline = match &cfg.baseline_file {
        None => None,
        Some(p) => {
            let text = read_bounded(p, "baseline_file")?;
            let snap: StateSnapshot = serde_json::from_str(&text)
                .map_err(|e| setup_err(format!("baseline_file {}: {e}", p.display())))?;
            let st = MemoryState::restore(snap)
                .map_err(|e| setup_err(format!("baseline_file {}: {e}", p.display())))?;
            Some(st)
        }
    };
    Ok(Prepared {
        cfg,
        markers,
        file_baseline,
    })
}
