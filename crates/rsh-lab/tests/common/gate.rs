//! What a `build` of a bundle compiled from a local reference proves whatever the load on the
//! host the test runs on.
//!
//! In these tests the reference is a local server too, so both sides of the timing test are
//! wall-clock latencies measured at different moments on a shared host. A CPU burst elsewhere
//! (the tests run in parallel) shifts a few samples by hundreds of microseconds, more than the
//! whole spread of a class answered after a fixed sleep, and the timing family rightly reports
//! the difference. Its verdict therefore says something about the host, not about the code
//! under test, and these assertions leave it out. The timing side is tested where the outcome
//! does not depend on the host: the statistics on fixed samples (`src/differ/tests.rs`,
//! `src/stats.rs`), a candidate 30 ms slower failing the family in `e2e_http.rs`, and the
//! replica's reproduction of captured latencies in `compiler_e2e.rs`
//! (`answers_given_at_different_speeds_keep_their_latency`), with margins no scheduling noise
//! reaches.
//!
//! All of that runs only when `RSH_LAB_TIMING` is set (`common::timing_enabled`). Without it a
//! build compares no response times, and these assertions require it to say so.

use rsh_lab::compiler::build::BuildOutcome;
use rsh_lab::score::{ComponentState, GateVerdict};
use rsh_profile::{CheckState, GateCheck};

/// Tiers a probe can be compiled to and replayed at.
const TIERS: [&str; 4] = ["exact", "parametric", "class", "policy"];

/// Asserts the byte side of a build's gate and the consistency of its timing side; returns
/// whether the timing family passed in every set (not asserted, see the module documentation).
///
/// - Bytes: every set's `bytes` component passed, every replayed probe passed the differ (no
///   finding) and kept the tier it was compiled to.
/// - Timing: the family was measured in every set (`timing` passed or failed, with a
///   procedure); no component other than `bytes` and `timing` was anything but waived.
/// - Verdicts: they follow from the components. A set passes exactly when its timing family
///   passed and fails otherwise; the build passes exactly when every set does.
///
/// A build that did not time anything (`report.timing` false) must say so: the family is
/// `not measured` in every set, no set or build passes, the bundle records `timing: not
/// measured` and the release gate is not passed. Returns true then.
pub fn assert_bytes_gate(b: &BuildOutcome) -> bool {
    let r = &b.report;
    assert!(!r.sets.is_empty(), "nothing replayed: {r:#?}");
    assert_eq!(r.sets.len(), b.diffs.len(), "{r:#?}");
    assert_eq!(r.sets.len(), b.scores.len(), "{r:#?}");
    let mut timing_passed = true;
    for ((set, d), sc) in r.sets.iter().zip(&b.diffs).zip(&b.scores) {
        for p in &d.probes {
            assert!(
                p.passed,
                "{}/{}: {:#?}",
                set.set,
                p.probe,
                p.findings.iter().take(4).collect::<Vec<_>>()
            );
        }
        assert_eq!(set.byte_parity, format!("{0}/{0}", set.probes), "{set:#?}");
        let state = |name: &str| {
            sc.components
                .iter()
                .find(|c| c.name == name)
                .map(|c| c.state)
        };
        assert_eq!(
            state("bytes"),
            Some(ComponentState::Passed),
            "{}: {:#?}",
            set.set,
            sc.components
        );
        let timing = state("timing");
        if r.timing {
            assert!(
                matches!(
                    timing,
                    Some(ComponentState::Passed | ComponentState::Failed)
                ) && d.timing_procedure.is_some(),
                "{}: timing family not measured: {:#?}",
                set.set,
                d.timing
            );
        } else {
            assert!(
                timing == Some(ComponentState::NotMeasured)
                    && d.timing_skipped
                    && d.timing_passed.is_none()
                    && d.timing.is_empty()
                    && d.timing_procedure.is_none(),
                "{}: timing reported without being measured: {:#?}",
                set.set,
                sc.components
            );
        }
        for c in &sc.components {
            if c.name != "bytes" && c.name != "timing" {
                assert_eq!(c.state, ComponentState::Waived, "{}: {c:#?}", set.set);
            }
        }
        let passed = timing == Some(ComponentState::Passed);
        assert_eq!(
            d.timing_passed,
            r.timing.then_some(passed),
            "{}: {:#?}",
            set.set,
            d.timing
        );
        let expected = match (r.timing, passed) {
            (false, _) => GateVerdict::Incomplete,
            (true, true) => GateVerdict::Pass,
            (true, false) => GateVerdict::Fail,
        };
        assert_eq!(sc.verdict, expected, "{}: {:#?}", set.set, sc.components);
        assert_eq!(set.verdict, expected, "{set:#?}");
        timing_passed &= passed;
    }
    for p in &r.probes {
        assert!(
            p.tier == p.compiled
                && TIERS.contains(&p.tier.as_str())
                && p.first_difference.is_none(),
            "{p:#?}"
        );
    }
    let expected = match (r.timing, timing_passed) {
        (false, _) => GateVerdict::Incomplete,
        (true, true) => GateVerdict::Pass,
        (true, false) => GateVerdict::Fail,
    };
    assert_eq!(r.verdict, expected, "{r:#?}");
    let recorded = |c: GateCheck| {
        r.checks
            .iter()
            .find(|(k, _, _)| *k == c)
            .map(|(_, s, _)| *s)
    };
    assert_eq!(
        recorded(GateCheck::Bytes),
        Some(CheckState::Passed),
        "{r:#?}"
    );
    if !r.timing {
        assert!(
            r.floors_us.is_empty() && r.residuals_us.is_empty(),
            "{r:#?}"
        );
        assert_eq!(
            recorded(GateCheck::Timing),
            Some(CheckState::NotMeasured),
            "{r:#?}"
        );
        assert_ne!(r.release_gate, "passed", "{r:#?}");
    }
    !r.timing || timing_passed
}
