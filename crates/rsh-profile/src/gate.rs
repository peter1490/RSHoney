//! The fidelity gate of a bundle (docs/03 §10): what was measured, and whether it is enough.
//!
//! A bundle carries what the lab measured over exactly its content
//! (`fidelity_gate.measured`). A check passes only when every probe of its sets was replayed:
//! over a part of them it is *incomplete*, which is not passed. Two questions are asked of it:
//! does it meet the thresholds the
//! bundle itself declares ([`crate::Bundle::gate_status`], what
//! [`crate::LoadOptions::require_gate_pass`] enforces), and does it meet what a caller requires
//! ([`crate::Bundle::gate_verdict`] with a [`GatePolicy`], what a farm asks before it exposes a
//! decoy). In both, a check that did not run is *not measured*, never passed, and a measurement
//! taken over other content counts as none.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::str::FromStr;

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::bundle::{GateStatus, LoadOptions, parse_yaml, read_dir_files, write_manifest};
use crate::error::{BundleError, Location};
use crate::generators::sha256_hex;
use crate::spec::{
    CheckRecord, CheckState, FidelityGateSpec, GateCheck, GateMeasurement, MeasuredCorpus,
    MeasuredTlsPersona, ProfileSpec,
};

/// Longest detail or reason copied into a verdict.
const MAX_REASON: usize = 200;

impl GateCheck {
    /// Every check: the release gate of docs/03 §10 in the order it lists them, then the
    /// held-out probes.
    pub const ALL: [GateCheck; 7] = [
        GateCheck::Tools,
        GateCheck::Bytes,
        GateCheck::Fingerprints,
        GateCheck::Detectors,
        GateCheck::Consistency,
        GateCheck::Timing,
        GateCheck::Generalisation,
    ];

    /// The name used in bundles, policies and reports.
    pub fn name(self) -> &'static str {
        match self {
            GateCheck::Bytes => "bytes",
            GateCheck::Tools => "tools",
            GateCheck::Fingerprints => "fingerprints",
            GateCheck::Detectors => "detectors",
            GateCheck::Consistency => "consistency",
            GateCheck::Timing => "timing",
            GateCheck::Generalisation => "generalisation",
        }
    }
}

impl fmt::Display for GateCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for GateCheck {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        GateCheck::ALL
            .into_iter()
            .find(|c| c.name() == s)
            .ok_or_else(|| {
                format!(
                    "unknown gate check {s:?} (one of {})",
                    GateCheck::ALL.map(GateCheck::name).join(", ")
                )
            })
    }
}

impl fmt::Display for CheckState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CheckState::Passed => "passed",
            CheckState::Failed => "failed",
            CheckState::NotMeasured => "not measured",
            CheckState::Incomplete => "incomplete",
        })
    }
}

/// What a caller requires of a bundle. The default is the release gate of docs/03 §10: every
/// check, byte and tool parity 100 %, no detector hit, no contradiction. A policy that requires
/// no check is passed by every bundle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GatePolicy {
    /// Checks that must have run and passed.
    pub required: BTreeSet<GateCheck>,
    pub min_byte_parity: f64,
    pub min_tool_parity: f64,
    pub max_detector_hits: u32,
    pub max_consistency_contradictions: u32,
    /// Share of the held-out probes that must match.
    pub min_held_out_parity: f64,
}

impl Default for GatePolicy {
    fn default() -> Self {
        Self::requiring(GateCheck::ALL)
    }
}

impl GatePolicy {
    /// The release gate's thresholds over the named checks.
    pub fn requiring(checks: impl IntoIterator<Item = GateCheck>) -> Self {
        Self {
            required: checks.into_iter().collect(),
            min_byte_parity: 1.0,
            min_tool_parity: 1.0,
            max_detector_hits: 0,
            max_consistency_contradictions: 0,
            min_held_out_parity: 1.0,
        }
    }

    /// What the bundle's own thresholds require.
    pub(crate) fn of_profile(g: &FidelityGateSpec) -> Self {
        let mut required = BTreeSet::from([GateCheck::Detectors, GateCheck::Consistency]);
        if g.byte_parity > 0.0 {
            required.insert(GateCheck::Bytes);
        }
        if g.tool_parity > 0.0 {
            required.insert(GateCheck::Tools);
        }
        if g.fingerprints_equal {
            required.insert(GateCheck::Fingerprints);
        }
        if g.timing_test {
            required.insert(GateCheck::Timing);
        }
        if g.held_out_parity > 0.0 {
            required.insert(GateCheck::Generalisation);
        }
        Self {
            required,
            min_byte_parity: g.byte_parity,
            min_tool_parity: g.tool_parity,
            max_detector_hits: g.detector_hits,
            max_consistency_contradictions: g.consistency_contradictions,
            min_held_out_parity: g.held_out_parity,
        }
    }
}

/// The verdict on one check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckVerdict {
    pub check: GateCheck,
    /// Whether the policy asked for it.
    pub required: bool,
    pub state: CheckState,
    /// What was compared, or why it is not passed.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// The verdict of a bundle under a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateReport {
    /// [`GateStatus::Failed`] if a required check failed, else [`GateStatus::Incomplete`] if
    /// one ran over only part of its probes, else [`GateStatus::NotMeasured`] if one did not
    /// run, else [`GateStatus::Passed`].
    pub status: GateStatus,
    /// Every check, required or not, in [`GateCheck::ALL`] order.
    pub checks: Vec<CheckVerdict>,
    /// When the measurement was taken (RFC 3339), if it applies to this content.
    pub measured_at: Option<String>,
    /// The tool and version that measured, if the measurement applies.
    pub measured_by: Option<String>,
    /// The TLS personas the measurement served, if it applies: what it says about TLS holds
    /// for a surface configured with a persona of the same name and digest only.
    pub tls_personas: Vec<MeasuredTlsPersona>,
}

impl GateReport {
    /// Whether every required check ran and passed.
    pub fn passed(&self) -> bool {
        self.status == GateStatus::Passed
    }

    /// Required checks that are in `state`.
    pub fn required_in(&self, state: CheckState) -> Vec<GateCheck> {
        self.checks
            .iter()
            .filter(|c| c.required && c.state == state)
            .map(|c| c.check)
            .collect()
    }

    /// One line per required check that is not passed.
    pub fn reasons(&self) -> Vec<String> {
        self.checks
            .iter()
            .filter(|c| c.required && c.state != CheckState::Passed)
            .map(|c| {
                if c.reason.is_empty() {
                    format!("{}: {}", c.check, c.state)
                } else {
                    format!("{}: {} ({})", c.check, c.state, c.reason)
                }
            })
            .collect()
    }
}

fn clip(s: &str) -> String {
    s.chars().take(MAX_REASON).collect()
}

/// The first set of `sets` whose probes were not all replayed, in words.
fn left_out(sets: &[MeasuredCorpus]) -> Option<String> {
    sets.iter().find(|c| c.replayed < c.probes).map(|c| {
        clip(&format!(
            "only {} of the {} probes of set {} were replayed",
            c.replayed, c.probes, c.set
        ))
    })
}

/// A parity recorded as passed, held against the probe counts of `sets`.
fn parity(
    value: Option<f64>,
    sets: &[MeasuredCorpus],
    min: f64,
    name: &str,
    detail: &str,
) -> (CheckState, String) {
    let failed = |why: String| (CheckState::Failed, why);
    let replayed: u64 = sets.iter().map(|c| u64::from(c.replayed)).sum();
    let passed: u64 = sets.iter().map(|c| u64::from(c.passed)).sum();
    if replayed == 0 {
        return (
            CheckState::NotMeasured,
            "recorded as passed without a replayed probe".into(),
        );
    }
    if sets
        .iter()
        .any(|c| c.passed > c.replayed || c.replayed > c.probes)
    {
        return failed("the corpus counts are inconsistent".into());
    }
    let Some(v) = value.filter(|v| *v <= 1.0) else {
        return failed("recorded as passed without a parity".into());
    };
    let counted = passed as f64 / replayed as f64;
    if v > counted + 1e-9 {
        return failed(format!(
            "records parity {v} but {passed} of {replayed} probes passed"
        ));
    }
    if v < min {
        return failed(format!("{name} {v} < {min}"));
    }
    match left_out(sets) {
        Some(why) => (CheckState::Incomplete, why),
        None => (CheckState::Passed, clip(detail)),
    }
}

/// The state of one check as the measurement and the thresholds make it. A recorded pass is only
/// believed when its own numbers support it.
fn check_state(
    check: GateCheck,
    record: Option<&CheckRecord>,
    m: &GateMeasurement,
    policy: &GatePolicy,
) -> (CheckState, String) {
    let Some(record) = record else {
        return (CheckState::NotMeasured, "no record".into());
    };
    match record.state {
        CheckState::NotMeasured => (CheckState::NotMeasured, clip(&record.detail)),
        CheckState::Failed => (CheckState::Failed, clip(&record.detail)),
        CheckState::Incomplete => (CheckState::Incomplete, clip(&record.detail)),
        CheckState::Passed => {
            let number = || record.value.filter(|v| v.is_finite() && *v >= 0.0);
            let failed = |why: String| (CheckState::Failed, why);
            // What was compared over the replayed corpus covers only what was replayed.
            let covered = |detail: &str| match left_out(&m.corpus) {
                Some(why) => (CheckState::Incomplete, why),
                None => (CheckState::Passed, clip(detail)),
            };
            match check {
                GateCheck::Bytes => parity(
                    number(),
                    &m.corpus,
                    policy.min_byte_parity,
                    "byte_parity",
                    &record.detail,
                ),
                GateCheck::Generalisation => parity(
                    number(),
                    &m.held_out,
                    policy.min_held_out_parity,
                    "held_out_parity",
                    &record.detail,
                ),
                GateCheck::Tools => {
                    let Some(v) = number().filter(|v| *v <= 1.0) else {
                        return failed("recorded as passed without a parity".into());
                    };
                    if v < policy.min_tool_parity {
                        return failed(format!("tool_parity {v} < {}", policy.min_tool_parity));
                    }
                    (CheckState::Passed, clip(&record.detail))
                }
                GateCheck::Detectors | GateCheck::Consistency => {
                    let (max, name) = if check == GateCheck::Detectors {
                        (policy.max_detector_hits, "detector_hits")
                    } else {
                        (
                            policy.max_consistency_contradictions,
                            "consistency_contradictions",
                        )
                    };
                    let Some(v) = number() else {
                        return failed("recorded as passed without a count".into());
                    };
                    if v > f64::from(max) {
                        return failed(format!("{name} {v} > {max}"));
                    }
                    if check == GateCheck::Consistency {
                        covered(&record.detail)
                    } else {
                        (CheckState::Passed, clip(&record.detail))
                    }
                }
                // Fingerprints and timing are compared probe by probe.
                GateCheck::Fingerprints | GateCheck::Timing => covered(&record.detail),
            }
        }
    }
}

/// Judges `gate` under `policy` for a bundle whose content digest is `content_sha256`.
pub(crate) fn evaluate(
    gate: &FidelityGateSpec,
    content_sha256: &str,
    policy: &GatePolicy,
) -> GateReport {
    let applies = gate
        .measured
        .as_ref()
        .filter(|m| m.content_sha256.eq_ignore_ascii_case(content_sha256));
    let checks: Vec<CheckVerdict> = GateCheck::ALL
        .into_iter()
        .map(|check| {
            let (state, reason) = match (applies, &gate.measured) {
                (Some(m), _) => check_state(check, m.checks.get(&check), m, policy),
                (None, Some(m)) => (
                    CheckState::NotMeasured,
                    format!(
                        "the measurement was taken over other content (recorded {:.16}, \
                         loaded {content_sha256:.16})",
                        m.content_sha256
                    ),
                ),
                (None, None) => (CheckState::NotMeasured, "no measurement".into()),
            };
            CheckVerdict {
                check,
                required: policy.required.contains(&check),
                state,
                reason,
            }
        })
        .collect();
    let failed: Vec<String> = checks
        .iter()
        .filter(|c| c.required && c.state == CheckState::Failed)
        .map(|c| format!("{}: {}", c.check, c.reason))
        .collect();
    let any = |state| checks.iter().any(|c| c.required && c.state == state);
    let status = if !failed.is_empty() {
        GateStatus::Failed(failed)
    } else if any(CheckState::Incomplete) {
        GateStatus::Incomplete
    } else if any(CheckState::NotMeasured) {
        GateStatus::NotMeasured
    } else {
        GateStatus::Passed
    };
    GateReport {
        status,
        checks,
        measured_at: applies.map(|m| m.at.clone()),
        measured_by: applies.map(|m| m.by.clone()),
        tls_personas: applies.map(|m| m.tls_personas.clone()).unwrap_or_default(),
    }
}

/// SHA-256 over the content a gate measurement applies to: every file of the bundle except
/// `manifest.yaml` and `signature.yaml`, with `profile.yaml` in its canonical form without
/// `fidelity_gate.measured`. Editing anything a measurement covers changes it.
pub(crate) fn content_digest_of(
    files: &BTreeMap<String, Bytes>,
    profile: &ProfileSpec,
) -> Result<String, String> {
    let mut canonical = profile.clone();
    canonical.fidelity_gate.measured = None;
    let canonical = crate::spec::to_yaml(&canonical)?;
    let mut listing = Vec::new();
    for (path, bytes) in files {
        if path == "manifest.yaml" || path == "signature.yaml" {
            continue;
        }
        let digest = if path == "profile.yaml" {
            sha256_hex(canonical.as_bytes())
        } else {
            sha256_hex(bytes)
        };
        listing.extend_from_slice(path.as_bytes());
        listing.push(0);
        listing.extend_from_slice(digest.as_bytes());
        listing.push(b'\n');
    }
    Ok(sha256_hex(&listing))
}

fn read_profile(files: &BTreeMap<String, Bytes>) -> Result<ProfileSpec, BundleError> {
    let bytes = files.get("profile.yaml").ok_or_else(|| {
        BundleError::single(
            Location::new("profile.yaml", ""),
            "profile.yaml is required",
        )
    })?;
    parse_yaml::<ProfileSpec>("profile.yaml", bytes).map_err(|d| BundleError {
        diagnostics: vec![d],
    })
}

/// The content digest of a bundle's files (see [`crate::GateMeasurement::content_sha256`]).
pub fn content_digest(files: &BTreeMap<String, Bytes>) -> Result<String, BundleError> {
    let profile = read_profile(files)?;
    content_digest_of(files, &profile)
        .map_err(|e| BundleError::single(Location::new("profile.yaml", ""), e))
}

/// What [`record_gate`] wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateRecorded {
    /// SHA-256 of the new `manifest.yaml`: the bundle's new identity.
    pub digest: String,
    /// The content the measurement is bound to.
    pub content_sha256: String,
    /// A `signature.yaml` signed the old manifest and was removed: sign again.
    pub signature_removed: bool,
}

/// Writes `measurement` into the `profile.yaml` of the bundle directory `root` and regenerates
/// `manifest.yaml`. `measurement.content_sha256` names the content that was measured
/// ([`crate::Bundle::content_sha256`] of the bundle the lab replayed); if the directory holds
/// other content now, nothing is written: what changed was not measured. A
/// `signature.yaml` covers the old manifest and is removed, so signing comes after measuring.
/// `profile.yaml` is rewritten in canonical form (comments are lost): meant for compiled
/// bundles.
pub fn record_gate(root: &Path, measurement: GateMeasurement) -> Result<GateRecorded, BundleError> {
    let opts = LoadOptions::default();
    let files = read_dir_files(root, &opts)?;
    let mut profile = read_profile(&files)?;
    let fail = |file: &str, e: String| BundleError::single(Location::new(file, ""), e);
    let content_sha256 =
        content_digest_of(&files, &profile).map_err(|e| fail("profile.yaml", e))?;
    if measurement.content_sha256 != content_sha256 {
        return Err(fail(
            "profile.yaml",
            format!(
                "the measurement is of content {:?}, but the bundle now holds {content_sha256}: \
                 not recorded",
                measurement.content_sha256
            ),
        ));
    }
    profile.fidelity_gate.measured = Some(measurement);
    let text = crate::spec::to_yaml(&profile).map_err(|e| fail("profile.yaml", e))?;
    let write = |name: &str, data: &[u8]| {
        let tmp = root.join(format!(".{name}.tmp"));
        std::fs::write(&tmp, data)
            .and_then(|()| std::fs::rename(&tmp, root.join(name)))
            .map_err(|e| fail(name, format!("cannot write: {e}")))
    };
    let signature = root.join("signature.yaml");
    let signature_removed = signature.exists();
    if signature_removed {
        std::fs::remove_file(&signature)
            .map_err(|e| fail("signature.yaml", format!("cannot remove: {e}")))?;
    }
    write("profile.yaml", text.as_bytes())?;
    write_manifest(root)?;
    let manifest = std::fs::read(root.join("manifest.yaml"))
        .map_err(|e| fail("manifest.yaml", format!("cannot read: {e}")))?;
    Ok(GateRecorded {
        digest: sha256_hex(&manifest),
        content_sha256,
        signature_removed,
    })
}

#[cfg(test)]
mod tests {
    use indexmap::IndexMap;

    use super::*;

    fn record(state: CheckState, value: Option<f64>) -> CheckRecord {
        CheckRecord {
            state,
            value,
            detail: String::new(),
        }
    }

    fn corpus(replayed: u32, passed: u32) -> MeasuredCorpus {
        MeasuredCorpus {
            set: "s".into(),
            version: 1,
            sha256: "0".repeat(64),
            probes: replayed,
            replayed,
            passed,
            repetitions: 3,
        }
    }

    fn gate(checks: IndexMap<GateCheck, CheckRecord>) -> FidelityGateSpec {
        FidelityGateSpec {
            tool_parity: 1.0,
            byte_parity: 1.0,
            detector_hits: 0,
            consistency_contradictions: 0,
            fingerprints_equal: true,
            timing_test: true,
            held_out_parity: 1.0,
            measured: Some(GateMeasurement {
                at: "2026-12-22T00:00:00Z".into(),
                by: "test".into(),
                content_sha256: "c".into(),
                references: Vec::new(),
                tls_personas: Vec::new(),
                corpus: vec![corpus(4, 4)],
                held_out: vec![corpus(2, 2)],
                checks,
                not_measured: Vec::new(),
            }),
        }
    }

    fn all_passed() -> IndexMap<GateCheck, CheckRecord> {
        GateCheck::ALL
            .into_iter()
            .map(|c| {
                let value = match c {
                    GateCheck::Bytes | GateCheck::Tools | GateCheck::Generalisation => Some(1.0),
                    GateCheck::Detectors | GateCheck::Consistency => Some(0.0),
                    _ => None,
                };
                (c, record(CheckState::Passed, value))
            })
            .collect()
    }

    #[test]
    fn every_check_passed_is_passed_under_the_release_policy() {
        let r = evaluate(&gate(all_passed()), "c", &GatePolicy::default());
        assert_eq!(r.status, GateStatus::Passed, "{:?}", r.reasons());
        assert!(r.passed() && r.reasons().is_empty());
        assert_eq!(r.measured_by.as_deref(), Some("test"));
        assert_eq!(r.checks.len(), 7);
    }

    #[test]
    fn a_missing_or_unmeasured_check_is_never_a_pass() {
        for check in GateCheck::ALL {
            for record in [None, Some(record(CheckState::NotMeasured, None))] {
                let mut checks = all_passed();
                match record {
                    Some(r) => checks.insert(check, r),
                    None => checks.shift_remove(&check),
                };
                let g = gate(checks);
                let release = evaluate(&g, "c", &GatePolicy::default());
                assert_eq!(release.status, GateStatus::NotMeasured, "{check}");
                assert_eq!(release.required_in(CheckState::NotMeasured), [check]);
                // A policy that does not name it does not care.
                let others = GateCheck::ALL.into_iter().filter(|c| *c != check);
                let r = evaluate(&g, "c", &GatePolicy::requiring(others));
                assert_eq!(r.status, GateStatus::Passed, "{check}: {:?}", r.reasons());
                // The verdict still says it was not measured.
                let v = r.checks.iter().find(|c| c.check == check).unwrap();
                assert_eq!((v.state, v.required), (CheckState::NotMeasured, false));
            }
        }
    }

    #[test]
    fn failed_beats_not_measured_and_each_threshold_bites() {
        let mut checks = all_passed();
        checks.insert(GateCheck::Timing, record(CheckState::NotMeasured, None));
        checks.insert(GateCheck::Bytes, record(CheckState::Failed, Some(0.5)));
        let r = evaluate(&gate(checks), "c", &GatePolicy::default());
        assert!(
            matches!(&r.status, GateStatus::Failed(f) if f[0].starts_with("bytes")),
            "{:?}",
            r.status
        );
        // A recorded pass whose numbers do not meet the thresholds is not one.
        for (check, value) in [
            (GateCheck::Bytes, Some(0.99)),
            (GateCheck::Bytes, None),
            (GateCheck::Bytes, Some(f64::NAN)),
            (GateCheck::Bytes, Some(2.0)),
            (GateCheck::Tools, Some(0.99)),
            (GateCheck::Tools, None),
            (GateCheck::Detectors, Some(1.0)),
            (GateCheck::Detectors, None),
            (GateCheck::Consistency, Some(1.0)),
            (GateCheck::Consistency, Some(-1.0)),
        ] {
            let mut checks = all_passed();
            checks.insert(check, record(CheckState::Passed, value));
            let r = evaluate(&gate(checks), "c", &GatePolicy::default());
            assert!(
                matches!(r.status, GateStatus::Failed(_)),
                "{check} {value:?}: {:?}",
                r.status
            );
        }
        // Thresholds are the policy's: a laxer one accepts them.
        let lax = GatePolicy {
            min_byte_parity: 0.5,
            max_detector_hits: 2,
            ..GatePolicy::default()
        };
        let mut checks = all_passed();
        checks.insert(GateCheck::Detectors, record(CheckState::Passed, Some(2.0)));
        let r = evaluate(&gate(checks), "c", &lax);
        assert_eq!(r.status, GateStatus::Passed, "{:?}", r.reasons());
    }

    #[test]
    fn byte_parity_must_be_backed_by_the_corpus_counts() {
        let policy = GatePolicy::requiring([GateCheck::Bytes]);
        let case = |corpora: Vec<MeasuredCorpus>| {
            let mut g = gate(all_passed());
            if let Some(m) = &mut g.measured {
                m.corpus = corpora;
            }
            evaluate(&g, "c", &policy).status
        };
        assert_eq!(case(vec![corpus(4, 4)]), GateStatus::Passed);
        assert_eq!(case(Vec::new()), GateStatus::NotMeasured);
        assert_eq!(case(vec![corpus(0, 0)]), GateStatus::NotMeasured);
        // Claims 100 % while a set lost a probe, or more passed than were replayed.
        assert!(matches!(case(vec![corpus(4, 3)]), GateStatus::Failed(_)));
        assert!(matches!(
            case(vec![corpus(4, 3), corpus(4, 5)]),
            GateStatus::Failed(_)
        ));
    }

    #[test]
    fn a_check_over_part_of_its_probes_is_incomplete_not_passed() {
        let part = |replayed, probes| MeasuredCorpus {
            probes,
            ..corpus(replayed, replayed)
        };
        let judge = |edit: &dyn Fn(&mut GateMeasurement)| {
            let mut g = gate(all_passed());
            if let Some(m) = &mut g.measured {
                edit(m);
            }
            evaluate(&g, "c", &GatePolicy::default())
        };
        // One of a hundred replayed, and every one of them matched.
        let r = judge(&|m| m.corpus = vec![corpus(4, 4), part(1, 100)]);
        assert_eq!(r.status, GateStatus::Incomplete, "{:?}", r.reasons());
        assert_eq!(
            r.required_in(CheckState::Incomplete),
            [
                GateCheck::Bytes,
                GateCheck::Fingerprints,
                GateCheck::Consistency,
                GateCheck::Timing
            ]
        );
        assert!(r.reasons()[0].contains("only 1 of the 100 probes"), "{r:?}");
        let r = judge(&|m| m.held_out = vec![part(2, 3)]);
        assert_eq!(r.status, GateStatus::Incomplete, "{:?}", r.reasons());
        assert_eq!(
            r.required_in(CheckState::Incomplete),
            [GateCheck::Generalisation]
        );
        // A failure in the part that was replayed is a failure; more replayed than the set
        // holds is no coverage.
        let r = judge(&|m| {
            m.corpus = vec![MeasuredCorpus {
                probes: 100,
                ..corpus(4, 3)
            }];
        });
        assert!(matches!(r.status, GateStatus::Failed(_)), "{:?}", r.status);
        let r = judge(&|m| m.held_out = vec![part(4, 3)]);
        assert!(matches!(r.status, GateStatus::Failed(_)), "{:?}", r.status);
        // Nothing held out: not measured, never passed.
        let r = judge(&|m| m.held_out.clear());
        assert_eq!(r.status, GateStatus::NotMeasured, "{:?}", r.reasons());
        assert_eq!(
            r.required_in(CheckState::NotMeasured),
            [GateCheck::Generalisation]
        );
        // What the lab itself recorded as incomplete stays so.
        let mut checks = all_passed();
        checks.insert(GateCheck::Bytes, record(CheckState::Incomplete, Some(1.0)));
        let r = evaluate(&gate(checks), "c", &GatePolicy::default());
        assert_eq!(r.status, GateStatus::Incomplete);
    }

    #[test]
    fn a_measurement_of_other_content_counts_as_none() {
        let r = evaluate(&gate(all_passed()), "d", &GatePolicy::default());
        assert_eq!(r.status, GateStatus::NotMeasured);
        assert_eq!(r.measured_at, None);
        assert!(r.checks[0].reason.contains("other content"), "{r:?}");
        let mut none = gate(all_passed());
        none.measured = None;
        let r = evaluate(&none, "c", &GatePolicy::default());
        assert_eq!(r.status, GateStatus::NotMeasured);
        assert!(r.checks[0].reason.contains("no measurement"), "{r:?}");
    }

    #[test]
    fn the_profile_policy_follows_its_thresholds() {
        let mut g = gate(all_passed());
        g.timing_test = false;
        g.fingerprints_equal = false;
        g.tool_parity = 0.0;
        g.held_out_parity = 0.0;
        let p = GatePolicy::of_profile(&g);
        assert_eq!(
            p.required,
            BTreeSet::from([
                GateCheck::Bytes,
                GateCheck::Detectors,
                GateCheck::Consistency
            ])
        );
        let g = gate(all_passed());
        assert_eq!(GatePolicy::of_profile(&g), GatePolicy::default());
    }

    #[test]
    fn check_names_parse_back() {
        for c in GateCheck::ALL {
            assert_eq!(c.name().parse::<GateCheck>(), Ok(c));
            assert_eq!(
                serde_json::to_value(c).unwrap(),
                serde_json::Value::String(c.name().into())
            );
        }
        assert!("byte".parse::<GateCheck>().is_err());
    }
}
