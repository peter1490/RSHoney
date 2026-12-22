//! End to end: capture two local reference servers with controlled variability, analyse,
//! then diff a faithful and a deliberately wrong candidate.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::{Faults, ShiftEnv};
use rsh_base::Env;
use rsh_lab::analysis::model::{Analysis, FieldClass};
use rsh_lab::analysis::{AnalyzeOptions, analyze};
use rsh_lab::capture::model::{Condition, ConditionKind, OutcomeKind, Party};
use rsh_lab::capture::view::Captures;
use rsh_lab::capture::{CaptureOptions, capture};
use rsh_lab::corpus::load_set;
use rsh_lab::differ::{Check, DiffOptions, diff};
use rsh_lab::recognise::{Alphabet, DateFormat, Structure};
use rsh_lab::score::{GateConfig, GateVerdict, score};
use rsh_lab::target::load_target;

async fn cap(
    root: &Path,
    corpus: &Path,
    target: &Path,
    kind: ConditionKind,
    label: &str,
    reps: u32,
    env: Arc<ShiftEnv>,
) -> PathBuf {
    let set = load_set(corpus).unwrap();
    let t = load_target(target).unwrap();
    let mut opts = CaptureOptions::new(Condition {
        kind,
        label: label.into(),
        note: None,
    });
    opts.reps = reps;
    let env: Arc<dyn Env> = env;
    capture(&set, &t, &opts, env, &root.join("captures"))
        .await
        .unwrap()
}

fn field<'a>(a: &'a Analysis, probe: &str, segment: &str) -> &'a FieldClass {
    &a.fields
        .iter()
        .find(|f| f.probe == probe && f.segment == segment)
        .unwrap_or_else(|| panic!("no field {probe} {segment}: {:#?}", a.fields))
        .class
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capture_analyse_and_diff_local_servers() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let corpus = common::write_corpus(root);
    let env = ShiftEnv::new();

    // Reference variant A: immediate repeats, then the same server three hours later.
    let a = common::start("web-a01", 41_000, env.clone(), Faults::default()).await;
    let ta = common::write_target(root, "ref-a", "A", a.addr, "web-a01");
    let c1 = cap(
        root,
        &corpus,
        &ta,
        ConditionKind::Immediate,
        "immediate",
        6,
        env.clone(),
    )
    .await;
    env.offset_ms.store(3 * 3_600_000, Ordering::SeqCst);
    let c2 = cap(
        root,
        &corpus,
        &ta,
        ConditionKind::TimeShift,
        "plus-3h",
        3,
        env.clone(),
    )
    .await;
    env.offset_ms.store(0, Ordering::SeqCst);
    // Reference variant B: another persona.
    let b = common::start("web-b07", 7, env.clone(), Faults::default()).await;
    let tb = common::write_target(root, "ref-b", "B", b.addr, "web-b07");
    let c3 = cap(
        root,
        &corpus,
        &tb,
        ConditionKind::PersonaVariant,
        "variant-b",
        3,
        env.clone(),
    )
    .await;

    let reference = Captures::load(&[c1, c2, c3]).unwrap();
    let an = analyze(&reference, &AnalyzeOptions::default()).unwrap();
    assert!(an.verdict.ok, "{:#?}", an.issues);

    // Classification of each controlled variable.
    match field(&an, "get-root", "m0/h/date/0") {
        FieldClass::Time {
            style, offset_s, ..
        } => {
            assert_eq!(style.format, DateFormat::Imf);
            assert!(offset_s.abs() < 2.0, "{offset_s}");
        }
        c => panic!("date: {c:?}"),
    }
    match field(&an, "get-root", "m0/h/set-cookie/0") {
        FieldClass::Random {
            alphabet,
            len_min,
            len_max,
            structure,
            ..
        } => {
            assert_eq!(*alphabet, Alphabet::HexLower);
            assert_eq!((*len_min, *len_max), (32, 32));
            assert_eq!(*structure, Structure::Hex);
        }
        c => panic!("cookie: {c:?}"),
    }
    match field(&an, "get-root", "m0/h/x-served-by/0") {
        FieldClass::Persona {
            fact, confirmed, ..
        } => {
            assert_eq!(fact, "hostname");
            assert!(*confirmed);
        }
        c => panic!("x-served-by: {c:?}"),
    }
    assert!(
        matches!(
            field(&an, "get-root", "m0/h/x-request-id/0"),
            FieldClass::Counter { .. }
        ),
        "{:?}",
        field(&an, "get-root", "m0/h/x-request-id/0")
    );
    let reflected = an
        .fields
        .iter()
        .find(|f| f.probe == "get-missing" && matches!(&f.class, FieldClass::Client { source, confirmed: true, .. } if source.starts_with("placeholder:rand.alnum:10#p")))
        .unwrap_or_else(|| panic!("{:#?}", an.fields));
    assert!(reflected.segment.contains("/b"), "{}", reflected.segment);
    let pm = an.probe("get-root").unwrap();
    assert_eq!(pm.outcome.kind, OutcomeKind::Fin);
    assert_eq!(pm.outcome.by, Party::Server);
    assert!(pm.outcome.consistent);

    let timing = common::timing_enabled();
    let opts = DiffOptions {
        timing_alpha: 0.001,
        timing,
        ..DiffOptions::default()
    };

    // Faithful candidate: same behaviour, its own persona.
    let c = common::start("web-c03", 900, env.clone(), Faults::default()).await;
    let tc = common::write_target(root, "cand-good", "C", c.addr, "web-c03");
    let cc = cap(
        root,
        &corpus,
        &tc,
        ConditionKind::Immediate,
        "candidate",
        6,
        env.clone(),
    )
    .await;
    let good = diff(&an, &Captures::load(&[cc]).unwrap(), &opts);
    for p in &good.probes {
        assert!(p.passed, "{}: {:#?}", p.probe, p.findings);
    }
    assert_eq!(good.byte_parity.ratio, 1.0);
    assert_ne!(good.timing_passed, Some(false), "{:#?}", good.timing);
    assert_eq!(good.timing_skipped, !timing);
    if !timing {
        eprintln!("skip: the timing family of both candidates (RSH_LAB_TIMING is not set)");
        assert_eq!(good.timing_passed, None, "{:#?}", good.timing);
    }
    let gate = GateConfig {
        waive: vec![
            "tools".into(),
            "fingerprints".into(),
            "detectors".into(),
            "consistency".into(),
        ],
        ..GateConfig::default()
    };
    let s = score(&good, None, &gate);
    assert_ne!(s.verdict, GateVerdict::Fail, "{s:#?}");

    // Wrong candidate: header casing, cookie alphabet, RST close, slow.
    let d = common::start(
        "web-d09",
        5,
        env.clone(),
        Faults {
            lower_served_by: true,
            upper_cookie: true,
            rst: true,
            extra_delay_ms: if timing { 30 } else { 0 },
        },
    )
    .await;
    let td = common::write_target(root, "cand-bad", "D", d.addr, "web-d09");
    let cd = cap(
        root,
        &corpus,
        &td,
        ConditionKind::Immediate,
        "candidate",
        6,
        env.clone(),
    )
    .await;
    let bad = diff(&an, &Captures::load(&[cd]).unwrap(), &opts);
    let root_probe = bad.probes.iter().find(|p| p.probe == "get-root").unwrap();
    assert!(!root_probe.passed);
    let by = |c: Check| root_probe.findings.iter().filter(move |f| f.check == c);
    let casing = by(Check::HeaderNames).next().expect("header-name finding");
    assert!(casing.message.contains("casing"), "{casing:?}");
    assert_eq!(casing.expected.as_deref(), Some("X-Served-By"));
    assert_eq!(casing.actual.as_deref(), Some("x-served-by"));
    let cookie = by(Check::HeaderValues).next().expect("cookie finding");
    assert_eq!(cookie.segment.as_deref(), Some("m0/h/set-cookie/0"));
    assert!(
        cookie.message.contains("alphabet") || cookie.message.contains("differ"),
        "{cookie:?}"
    );
    let outcome = by(Check::Outcome).next().expect("outcome finding");
    assert!(
        outcome.actual.as_deref().unwrap_or("").starts_with("rst"),
        "{outcome:?}"
    );
    assert_eq!(
        bad.timing_passed,
        timing.then_some(false),
        "{:#?}",
        bad.timing
    );
    let s = score(&bad, None, &gate);
    assert_eq!(s.verdict, GateVerdict::Fail);
    let md = rsh_lab::report::diff_markdown(&bad);
    assert!(md.contains("x-served-by"), "{md}");
}
