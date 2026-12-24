//! Profile compiler end to end: capture local reference servers (code in `tests/common`),
//! analyse, compile, load with the real loader, serve with the real runtime behind the real HTTP
//! engine, replay the corpus and gate.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::gate::assert_bytes_gate;
use common::{Faults, ShiftEnv};
use rsh_base::{Env, SystemEnv};
use rsh_lab::analysis::{AnalyzeOptions, analyze};
use rsh_lab::capture::model::{Condition, ConditionKind};
use rsh_lab::capture::view::Captures;
use rsh_lab::capture::{CaptureOptions, capture};
use rsh_lab::compiler::build::{BuildOptions, build};
use rsh_lab::compiler::{CompilerConfig, Source, compile, write_bundle};
use rsh_lab::corpus::load_set;
use rsh_lab::score::GateVerdict;
use rsh_lab::target::load_target;
use rsh_profile::spec::{DistributionSpec, ProfileSpec};

pub async fn cap(
    root: &Path,
    corpus: &Path,
    target: &Path,
    kind: ConditionKind,
    label: &str,
    reps: u32,
    env: Arc<dyn Env>,
) -> PathBuf {
    let set = load_set(corpus).unwrap();
    let t = load_target(target).unwrap();
    let mut opts = CaptureOptions::new(Condition {
        kind,
        label: label.into(),
        note: None,
    });
    opts.reps = reps;
    capture(&set, &t, &opts, env, &root.join("captures"))
        .await
        .unwrap()
}

/// Build options for the tests: the defaults, with the timing family at a family-wise level of
/// 0.001 as in `e2e_http.rs`. The tests assert the gate through [`common::gate`]: bytes, and a
/// timing family measured and reflected in the verdicts; whether it passes depends on the load
/// on the host (see there).
pub fn build_opts(corpus: &Path, out: &Path) -> BuildOptions {
    let mut o = BuildOptions::new(vec![corpus.to_path_buf()], out.to_path_buf());
    o.diff.timing_alpha = 0.001;
    o.timing = common::timing_enabled();
    o
}

pub fn config() -> CompilerConfig {
    let mut c = CompilerConfig::default();
    c.profile.vendor = Some("lab".into());
    c.profile.name = Some("lab-demo".into());
    c.profile.version = Some("2.4".into());
    c.profile.build = Some("test".into());
    c
}

/// Reference captures of the demo server: two personas, immediate repeats and a time shift.
async fn demo_reference(root: &Path, env: Arc<ShiftEnv>) -> (PathBuf, Source) {
    let corpus = common::write_corpus(root);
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
    let dirs = vec![c1, c2, c3];
    let caps = Captures::load(&dirs).unwrap();
    let an = analyze(&caps, &AnalyzeOptions::default()).unwrap();
    assert!(an.verdict.ok, "{:#?}", an.issues);
    let path = root.join("analysis.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&an).unwrap()).unwrap();
    (corpus, Source::load(&path, &dirs).unwrap())
}

/// A temporary directory, kept (and printed) when `RSH_LAB_KEEP` is set.
pub struct Tmp {
    _guard: Option<tempfile::TempDir>,
    pub path: PathBuf,
}

pub fn tmp() -> Tmp {
    let t = tempfile::tempdir().unwrap();
    if std::env::var_os("RSH_LAB_KEEP").is_some() {
        let p = t.keep();
        eprintln!("kept {}", p.display());
        Tmp {
            _guard: None,
            path: p,
        }
    } else {
        let p = t.path().to_path_buf();
        Tmp {
            _guard: Some(t),
            path: p,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn faithful_round_trip_passes_the_gate() {
    let tmp = tmp();
    let root = tmp.path.as_path();
    let env = ShiftEnv::new();
    let (corpus, src) = demo_reference(root, env.clone()).await;
    let sys: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let compiled = match compile(std::slice::from_ref(&src), &config(), sys.clone()).await {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };
    let out = root.join("bundle");
    write_bundle(&compiled, &out).unwrap();
    let opts = build_opts(&corpus, &root.join("replica-captures"));
    let b = build(&out, std::slice::from_ref(&src), &opts, sys)
        .await
        .unwrap();
    // Every probe byte-identical to the reference, the timing family measured and the verdicts
    // following from it (its own verdict depends on the host's load: `common::gate`).
    assert_bytes_gate(&b);
    assert_measurement_recorded(&out, &b);
    // One floor, measured through the rig, and one replica capture per repetition; the
    // calibration captures are not left behind.
    let reps = usize::try_from(build_opts(&corpus, root).reps).unwrap();
    assert_eq!(b.report.sets[0].rep_captures.len(), reps);
    assert!(!root.join("replica-captures").join(".calibration").exists());
    assert!(!root.join("replica-captures").join(".warmup").exists());
    if !common::timing_enabled() {
        eprintln!("skip: latency floors and residuals (RSH_LAB_TIMING is not set)");
        return;
    }
    assert_eq!(b.report.floors_us.len(), reps);
    // Each repetition's floor is corrected by the overhead the replica's own answers showed
    // (warm-up and earlier repetitions); the warm-up capture is discarded.
    assert_eq!(b.report.floor_corrections_us.len(), reps);
    assert_eq!(b.report.residuals_us.len(), reps);
    assert!(
        b.report.residuals_us.iter().all(|r| r.abs() < 20_000),
        "{:?}",
        b.report.residuals_us
    );
    // Every timing class whose answers were paired reports its residual.
    assert!(!b.report.residuals_by_class_us.is_empty());
    assert!(
        b.report
            .residuals_by_class_us
            .values()
            .all(|(n, m)| *n > 0 && m.abs() < 20_000),
        "{:?}",
        b.report.residuals_by_class_us
    );
}

/// The bundle on disk carries what `build` measured, bound to its content, and what it did
/// not measure; a loader that requires the gate refuses it for the checks that did not run.
fn assert_measurement_recorded(bundle: &Path, b: &rsh_lab::compiler::build::BuildOutcome) {
    use rsh_profile::{Bundle, CheckState, GateCheck, GatePolicy, GateStatus, LoadOptions};
    let loaded = Bundle::load_dir(bundle, &LoadOptions::default()).unwrap();
    assert_eq!(loaded.digest(), b.report.bundle_digest);
    let m = loaded.spec().fidelity_gate.measured.as_ref().unwrap();
    assert_eq!(m.content_sha256, loaded.content_sha256());
    assert!(m.by.starts_with("rsh-lab "), "{}", m.by);
    assert_eq!(m.references.len(), 2, "{:#?}", m.references);
    let corpus = m.corpus.first().unwrap();
    assert_eq!(
        (corpus.replayed, corpus.passed),
        (corpus.probes, corpus.probes),
        "{corpus:?}"
    );
    let state = |c: GateCheck| m.checks.get(&c).map(|r| r.state);
    assert_eq!(state(GateCheck::Bytes), Some(CheckState::Passed));
    // No tool, fingerprint or detector runs inside `build`, so none of them is a pass.
    for c in [
        GateCheck::Tools,
        GateCheck::Fingerprints,
        GateCheck::Detectors,
    ] {
        assert_eq!(state(c), Some(CheckState::NotMeasured), "{c}");
    }
    let bytes_only = GatePolicy::requiring([GateCheck::Bytes]);
    assert!(loaded.gate_verdict(&bytes_only).passed());
    let release = loaded.gate_verdict(&GatePolicy::default());
    assert!(!release.passed());
    if !b.report.timing {
        assert_eq!(state(GateCheck::Timing), Some(CheckState::NotMeasured));
        assert_eq!(release.status, GateStatus::NotMeasured, "{release:#?}");
        assert!(
            release
                .reasons()
                .iter()
                .any(|r| r.starts_with("timing: not measured")),
            "{:?}",
            release.reasons()
        );
    }
    let strict = LoadOptions {
        require_gate_pass: true,
        ..LoadOptions::default()
    };
    let error = Bundle::load_dir(bundle, &strict).unwrap_err().to_string();
    assert!(error.contains("fidelity gate not passed"), "{error}");
    // The provenance sidecar follows the bundle's new digest.
    assert_eq!(
        rsh_lab::compiler::load_provenance(bundle)
            .unwrap()
            .bundle_digest,
        b.report.bundle_digest
    );
}

const FAMILY: &str = r#"  - id: doc-alpha
    steps:
      - send: 'GET /docs/alpha HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: doc-bravo
    steps:
      - send: 'GET /docs/bravo HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: doc-charlie
    steps:
      - send: 'GET /docs/charlie HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: doc-delta
    steps:
      - send: 'GET /docs/delta HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: doc-foxtrot
    steps:
      - send: 'GET /docs/foxtrot HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: miss-old-page
    tags: ["class:unknown-path"]
    steps:
      - send: 'GET /old/page.html HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: miss-admin
    tags: ["class:unknown-path"]
    steps:
      - send: 'GET /administrator/index.php HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: miss-backup
    tags: ["class:unknown-path"]
    steps:
      - send: 'GET /backup.tar.gz HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: miss-git
    tags: ["class:unknown-path"]
    steps:
      - send: 'GET /.git/config HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
"#;

/// Captures and analyses the family server (`special` treated differently).
async fn family_reference(root: &Path, special: Option<&str>) -> (PathBuf, Source, common::Server) {
    let env = ShiftEnv::new();
    let corpus = common::write_set(root, "family", FAMILY);
    let s = common::start_family(env.clone(), special.map(str::to_owned)).await;
    let t = common::write_target(root, "family", "A", s.addr, "web-f01");
    let c = cap(
        root,
        &corpus,
        &t,
        ConditionKind::Immediate,
        "immediate",
        4,
        env.clone(),
    )
    .await;
    let dirs = vec![c];
    let an = analyze(&Captures::load(&dirs).unwrap(), &AnalyzeOptions::default()).unwrap();
    assert!(an.verdict.ok, "{:#?}", an.issues);
    let path = root.join("family-analysis.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&an).unwrap()).unwrap();
    (corpus, Source::load(&path, &dirs).unwrap(), s)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generalisation_accepted_when_it_holds() {
    let tmp = tmp();
    let root = tmp.path.as_path();
    let (corpus, src, _server) = family_reference(root, None).await;
    let sys: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let c = compile(std::slice::from_ref(&src), &config(), sys.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let props = &c.report.proposals;
    let class = props
        .iter()
        .find(|p| p.kind == "class")
        .expect("class proposal");
    assert!(class.accepted, "{class:#?}");
    assert_eq!(class.members.len(), 4);
    assert!(!class.held_out.is_empty() && !class.trained.is_empty());
    assert!(class.reason.contains("held-out"), "{}", class.reason);
    let param = props
        .iter()
        .find(|p| p.kind == "parametric")
        .expect("parametric proposal");
    assert!(param.accepted, "{param:#?}");
    assert_eq!(param.family, "/docs/{p}");
    // The family's exact routes are gone: one class route, one parametric route.
    assert_eq!(
        c.routes.len(),
        2,
        "{:#?}",
        c.routes.iter().map(|r| &r.id).collect::<Vec<_>>()
    );
    let tier = |p: &str| {
        c.report
            .probes
            .iter()
            .find(|x| x.probe == p)
            .map(|x| x.tier.clone())
            .unwrap()
    };
    assert_eq!(tier("miss-git"), "class");
    assert_eq!(tier("doc-delta"), "parametric");
    // The `/docs/{p}` documents are answered by the parametric route, not the class rule: no
    // exception.
    assert!(class.exceptions.is_empty(), "{:?}", class.exceptions);
    // Over TCP through the engine.
    let out = root.join("bundle");
    write_bundle(&c, &out).unwrap();
    let b = build(
        &out,
        std::slice::from_ref(&src),
        &build_opts(&corpus, &root.join("replica")),
        sys,
    )
    .await
    .unwrap();
    assert_bytes_gate(&b);
    assert!(b.report.probes.iter().any(|p| p.tier == "class"));
    assert!(b.report.probes.iter().any(|p| p.tier == "parametric"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupted_bundle_fails_with_a_precise_finding() {
    let tmp = tmp();
    let root = tmp.path.as_path();
    let env = ShiftEnv::new();
    let (corpus, src) = demo_reference(root, env.clone()).await;
    let sys: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let mut c = compile(std::slice::from_ref(&src), &config(), sys.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    // One byte of one constant header, then a fresh manifest so the loader accepts it.
    let routes = String::from_utf8(c.files["routes/compiled.yaml"].to_vec()).unwrap();
    assert!(routes.contains("Server: lab-demo/2.4"));
    c.files.insert(
        "routes/compiled.yaml".into(),
        routes
            .replace("Server: lab-demo/2.4", "Server: lab-demo/2.5")
            .into(),
    );
    c.files.remove("manifest.yaml");
    let m = rsh_profile::build_manifest(&c.files);
    c.files.insert(
        "manifest.yaml".into(),
        rsh_profile::manifest_yaml(&m).into(),
    );
    let out = root.join("bundle");
    write_bundle(&c, &out).unwrap();
    let b = build(
        &out,
        std::slice::from_ref(&src),
        &build_opts(&corpus, &root.join("replica")),
        sys,
    )
    .await
    .unwrap();
    assert_eq!(b.report.verdict, GateVerdict::Fail);
    for p in &b.report.probes {
        assert_eq!(p.tier, "failed", "{p:?}");
        let f = p.first_difference.as_deref().unwrap_or("");
        assert!(
            f.contains("m0/h/server/0") && f.contains("2.4") && f.contains("2.5"),
            "{f}"
        );
    }
    let finding = b.diffs[0].probes[0]
        .findings
        .iter()
        .find(|f| f.segment.as_deref() == Some("m0/h/server/0"))
        .unwrap();
    assert_eq!(finding.check, rsh_lab::differ::Check::HeaderValues);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generalisation_rejected_with_counter_example_and_holdout() {
    let tmp = tmp();
    let root = tmp.path.as_path();
    let sys: Arc<dyn Env> = Arc::new(SystemEnv::new());
    // Which members the parametric proposal trains on and holds out (deterministic split).
    let (_, uniform, s0) = family_reference(&root.join("uniform"), None).await;
    drop(s0);
    let c0 = compile(std::slice::from_ref(&uniform), &config(), sys.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let p0 = c0
        .report
        .proposals
        .iter()
        .find(|p| p.kind == "parametric")
        .unwrap()
        .clone();
    let path_of = |label: &str| {
        let probe = label
            .split('/')
            .nth(1)
            .unwrap()
            .split('#')
            .next()
            .unwrap()
            .to_owned();
        (
            probe.clone(),
            format!("/docs/{}", probe.trim_start_matches("doc-")),
        )
    };
    // (1) A held-out member is special: training agrees, the hold-out prediction fails.
    let (held_probe, held_path) = path_of(&p0.held_out[0]);
    let dir = root.join("held");
    let (corpus, src, _s) = family_reference(&dir, Some(&held_path)).await;
    let c = compile(std::slice::from_ref(&src), &config(), sys.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let p = c
        .report
        .proposals
        .iter()
        .find(|p| p.kind == "parametric")
        .unwrap();
    assert!(!p.accepted);
    assert!(
        p.reason.starts_with("held-out") && p.reason.contains(&held_probe),
        "{}",
        p.reason
    );
    // Rejected members fall back to exact routes and still reproduce.
    let tier = |c: &rsh_lab::compiler::Compiled, p: &str| {
        c.report
            .probes
            .iter()
            .find(|x| x.probe == p)
            .map(|x| x.tier.clone())
            .unwrap()
    };
    assert_eq!(tier(&c, &held_probe), "exact");
    let out = dir.join("bundle");
    write_bundle(&c, &out).unwrap();
    let b = build(
        &out,
        std::slice::from_ref(&src),
        &build_opts(&corpus, &dir.join("replica")),
        sys.clone(),
    )
    .await
    .unwrap();
    assert_bytes_gate(&b);
    // (2) A trained member is special: the counter-example names both members and the byte.
    let (trained_probe, trained_path) = path_of(&p0.trained[p0.trained.len() - 1]);
    let dir = root.join("trained");
    let (_, src, _s2) = family_reference(&dir, Some(&trained_path)).await;
    let c = compile(std::slice::from_ref(&src), &config(), sys.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let p = c
        .report
        .proposals
        .iter()
        .find(|p| p.kind == "parametric")
        .unwrap();
    assert!(!p.accepted);
    assert!(
        p.reason.contains(&trained_probe) && p.reason.contains("first differing byte"),
        "{}",
        p.reason
    );
    assert_eq!(tier(&c, &trained_probe), "exact");
}

const FLOW: &str = r#"  - id: account-anon
    steps:
      - send: 'GET /account HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: idle, idle_ms: 150, timeout_ms: 3000 }
      - close: { mode: fin }
  - id: login-then-account
    steps:
      - send: 'POST /login HTTP/1.1\r\nHost: {{target.host}}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 22\r\n\r\nuser=alice&pass=secret'
      - recv: { until: idle, idle_ms: 150, timeout_ms: 3000 }
      - send: 'GET /account HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: idle, idle_ms: 150, timeout_ms: 3000 }
      - close: { mode: fin }
"#;

/// `FLOW` plus an anonymous `GET /account` that follows another request on its connection: the
/// anonymous and the logged-in answers then share request position 2.
const FLOW_AFTER_OTHER: &str = r#"  - id: root-then-account
    steps:
      - send: 'GET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: idle, idle_ms: 150, timeout_ms: 3000 }
      - send: 'GET /account HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: idle, idle_ms: 150, timeout_ms: 3000 }
      - close: { mode: fin }
"#;

/// Flow reports of one kind, sorted.
fn flows_of(c: &rsh_lab::compiler::Compiled, kind: &str) -> Vec<String> {
    let mut v: Vec<String> = c
        .report
        .flows
        .iter()
        .filter(|f| f.kind == kind)
        .map(|f| f.detail.clone())
        .collect();
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stateful_login_flow_compiled_and_replayed() {
    // Request features cannot tell the anonymous `GET /account` (first request of its
    // connection) from the logged-in one (second, after the login): their positions in the
    // connection do, and position is tried before connection history (FORMATS.md, "Request
    // position").
    let c = login_flow(FLOW).await;
    assert_eq!(
        flows_of(&c, "request-count"),
        vec![
            "route flow.account-anon.0 answers request 1 of a connection only".to_owned(),
            "route flow.login-then-account.1 answers request 2 of a connection only".to_owned(),
        ],
        "{:#?}",
        c.report.flows
    );
    assert!(flows_of(&c, "history").is_empty(), "{:#?}", c.report.flows);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stateful_login_flow_told_apart_by_history_when_positions_overlap() {
    // An anonymous `GET /account` in position 2 as well: positions no longer separate the
    // answers, the route that answered the previous request does.
    let c = login_flow(&format!("{FLOW}{FLOW_AFTER_OTHER}")).await;
    assert!(
        flows_of(&c, "request-count").is_empty(),
        "{:#?}",
        c.report.flows
    );
    assert_eq!(
        flows_of(&c, "history"),
        vec![
            "route flow.account-anon.0 answers only in state start".to_owned(),
            "route flow.login-then-account.1 answers only in state after-flow-login-then-account-0"
                .to_owned(),
            "route flow.root-then-account.1 answers only in state after-flow-root-then-account-0"
                .to_owned(),
        ],
        "{:#?}",
        c.report.flows
    );
}

/// Captures the login server answering `probes`, checks the analysis, compiles (a session flow
/// carrying the issued value), builds and gates the bundle (every answer replayed byte for byte:
/// the flow's state reached the replica's answers); returns the compile.
async fn login_flow(probes: &str) -> rsh_lab::compiler::Compiled {
    let tmp = tmp();
    let root = tmp.path.as_path();
    let env = ShiftEnv::new();
    let corpus = common::write_set(root, "flow", probes);
    let s = common::start_login(env.clone()).await;
    let t = common::write_target(root, "login", "A", s.addr, "web-l01");
    let dirs = vec![
        cap(
            root,
            &corpus,
            &t,
            ConditionKind::Immediate,
            "immediate",
            5,
            env.clone(),
        )
        .await,
    ];
    let an = analyze(&Captures::load(&dirs).unwrap(), &AnalyzeOptions::default()).unwrap();
    assert!(an.verdict.ok, "{:#?}", an.issues);
    assert!(
        an.fields.iter().any(|f| matches!(
            &f.class,
            rsh_lab::analysis::model::FieldClass::State {
                source: rsh_lab::analysis::model::StateSource::Echo { .. }
            }
        )),
        "{:#?}",
        an.fields
    );
    let path = root.join("analysis.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&an).unwrap()).unwrap();
    let src = Source::load(&path, &dirs).unwrap();
    let sys: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let c = compile(std::slice::from_ref(&src), &config(), sys.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(
        c.files.contains_key("flows/session.yaml"),
        "{:?}",
        c.files.keys().collect::<Vec<_>>()
    );
    assert_eq!(
        flows_of(&c, "issued-value"),
        vec![
            "route flow.login-then-account.0 issues the value later routes read as flow.session.vars.e1"
                .to_owned()
        ],
        "{:#?}",
        c.report.flows
    );
    let out = root.join("bundle");
    write_bundle(&c, &out).unwrap();
    let b = build(
        &out,
        std::slice::from_ref(&src),
        &build_opts(&corpus, &root.join("replica")),
        sys,
    )
    .await
    .unwrap();
    assert_bytes_gate(&b);
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provenance_covers_every_byte_and_explain_is_correct() {
    use rsh_lab::compiler::provenance::{SpanKind, explain, verify};
    let tmp = tmp();
    let root = tmp.path.as_path();
    let env = ShiftEnv::new();
    let (_, src) = demo_reference(root, env.clone()).await;
    let sys: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let c = compile(std::slice::from_ref(&src), &config(), sys)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let rx_of = |rr: &rsh_lab::compiler::provenance::RunRef| {
        src.captures
            .runs
            .iter()
            .find(|r| r.run.run == rr.run)
            .map(|r| r.rx.clone())
    };
    let blobs: std::collections::BTreeMap<String, Vec<u8>> = c
        .files
        .iter()
        .filter_map(|(k, v)| k.strip_prefix("blobs/").map(|s| (s.to_owned(), v.to_vec())))
        .collect();
    verify(&c.provenance, &c.routes, &blobs, &rx_of).unwrap();
    // As written with the bundle and read back: every served byte still leads to its capture.
    let out = root.join("bundle");
    write_bundle(&c, &out).unwrap();
    let read = rsh_lab::compiler::load_provenance(&out).unwrap();
    verify(&read, &c.routes, &blobs, &rx_of).unwrap();
    let bytes = |p: &rsh_lab::compiler::provenance::Provenance| -> usize {
        p.routes.iter().flat_map(|r| &r.wire).map(|s| s.len).sum()
    };
    assert_eq!(bytes(&read), bytes(&c.provenance));
    for rp in &c.provenance.routes {
        let rx = rx_of(&rp.exemplar).unwrap();
        let total: usize = rp.wire.iter().map(|s| s.len).sum();
        // Spans tile the response and map to one contiguous range of the exemplar.
        assert_eq!(
            rp.wire.first().unwrap().rx[1] - rp.wire.first().unwrap().rx[0],
            rp.wire[0].len
        );
        assert_eq!(
            rp.wire.last().unwrap().rx[1] - rp.wire.first().unwrap().rx[0],
            total
        );
        for off in (0..total).step_by(7).chain([total - 1]) {
            let s = rp
                .wire
                .iter()
                .find(|s| off >= s.off && off < s.off + s.len)
                .unwrap();
            let text = explain(&c.provenance, &rp.route, off, Some(&rx)).unwrap();
            let at = s.rx[0] + (off - s.off);
            assert!(text.contains(&format!("rx byte {at}")), "{text}");
            assert!(text.contains(&format!("0x{:02x}", rx[at])), "{text}");
            match &s.kind {
                SpanKind::Literal { .. } => assert!(text.contains("literal"), "{text}"),
                SpanKind::Field { expr, .. } => {
                    assert!(text.contains(&format!("${{{expr}}}")), "{text}")
                }
                SpanKind::Computed { what } => assert!(text.contains(what.as_str()), "{text}"),
            }
        }
        assert!(explain(&c.provenance, &rp.route, total, Some(&rx)).is_err());
    }
    // The date of the root route is a generator; a byte of `Server:` is a literal.
    let root_route = c
        .provenance
        .routes
        .iter()
        .find(|r| r.route.contains("get-root"))
        .unwrap();
    assert!(root_route.wire.iter().any(|s| matches!(&s.kind, SpanKind::Field { class, .. } if class.contains("time") || class.contains("clock"))), "{:#?}", root_route.wire);
    // A gap in the sidecar is caught.
    let mut broken = c.provenance.clone();
    broken.routes[0].wire.remove(1);
    assert!(verify(&broken, &c.routes, &blobs, &rx_of).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leftover_reference_literal_fails_the_compile() {
    let tmp = tmp();
    let root = tmp.path.as_path();
    let env = ShiftEnv::new();
    // The reference names its configured host (the target's `host:`) although the request says
    // `localhost` (compiled to a persona fact), and carries its node name base64-encoded in a
    // cookie, which the analysis does not bind: a literal that must not survive.
    let corpus = common::write_set(
        root,
        "leak",
        "  - id: root\n    steps:\n      - send: 'GET / HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n'\n      - recv: { until: close, timeout_ms: 5000 }\n",
    );
    let s = common::start_canonical(env.clone(), "www.example.test", "web-c01").await;
    let t = common::write_target(root, "canonical", "A", s.addr, "web-c01");
    let dirs = vec![
        cap(
            root,
            &corpus,
            &t,
            ConditionKind::Immediate,
            "immediate",
            4,
            env.clone(),
        )
        .await,
    ];
    let an = analyze(&Captures::load(&dirs).unwrap(), &AnalyzeOptions::default()).unwrap();
    assert!(an.verdict.ok, "{:#?}", an.issues);
    let path = root.join("analysis.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&an).unwrap()).unwrap();
    let src = Source::load(&path, &dirs).unwrap();
    let sys: Arc<dyn Env> = Arc::new(SystemEnv::new());
    match compile(std::slice::from_ref(&src), &config(), sys.clone()).await {
        Err(rsh_lab::compiler::CompileError::Leftover(hits)) => {
            assert!(
                hits.iter().any(|h| h.file == "routes/compiled.yaml"
                    && h.what == "persona fact hostname (Base64)"),
                "{hits:#?}"
            );
            // The canonical host became a fact reference, not a literal.
            assert!(hits.iter().all(|h| h.what != "target host"), "{hits:#?}");
            // The report names what the value is, never the value.
            assert!(
                hits.iter()
                    .all(|h| !h.what.contains("web-c01") && !h.what.contains("d2Vi"))
            );
        }
        Err(e) => panic!("{e}"),
        Ok(c) => panic!(
            "a literal host name survived:\n{}",
            String::from_utf8_lossy(&c.files["routes/compiled.yaml"])
        ),
    }
    // An explicit allowance lets it through.
    let mut cfg = config();
    cfg.allow_literals = vec!["d2ViLWMwMQ==".into()];
    let c = compile(std::slice::from_ref(&src), &cfg, sys)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let routes = String::from_utf8_lossy(&c.files["routes/compiled.yaml"]).into_owned();
    assert!(
        routes.contains("fact: canonical_host") && !routes.contains("www.example.test"),
        "{routes}"
    );
    assert!(
        c.report
            .required_facts
            .iter()
            .any(|f| f.path == "canonical_host"),
        "{:?}",
        c.report.required_facts
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn learn_adds_routes_without_breaking_others() {
    use rsh_lab::compiler::learn::learn;
    let tmp = tmp();
    let root = tmp.path.as_path();
    let env = ShiftEnv::new();
    let (demo_corpus, demo) = demo_reference(&root.join("demo"), env.clone()).await;
    let sys: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let c = compile(std::slice::from_ref(&demo), &config(), sys.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let out = root.join("bundle");
    write_bundle(&c, &out).unwrap();
    let before = c.routes.len();
    let (family_corpus, family, _s) = family_reference(&root.join("family"), None).await;
    let (c2, report) = learn(&out, vec![family.clone()], None, sys.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(report.added_sources, vec!["family".to_owned()]);
    assert!(
        report.removed.is_empty() && report.changed.is_empty(),
        "{report:#?}"
    );
    assert_eq!(report.unchanged, before);
    assert!(!report.generalised.is_empty() || !report.added.is_empty());
    assert_eq!(
        c2.routes.len(),
        before + report.added.len() + report.generalised.len()
    );
    assert_ne!(report.old_digest, report.new_digest);
    let out2 = root.join("bundle2");
    write_bundle(&c2, &out2).unwrap();
    // The gate over the whole corpus: both sets.
    let mut o = build_opts(&demo_corpus, &root.join("replica"));
    o.corpora.push(family_corpus);
    let b = build(&out2, &[demo, family], &o, sys).await.unwrap();
    assert_bytes_gate(&b);
    assert_eq!(b.report.sets.len(), 2);
}

/// Fresh captures of a changed reference are classified: content change, new variability,
/// behavioural change (header order, or a timing class that no longer passes).
///
/// A timing item compares the latencies of two sessions of a local server on a shared host, so
/// whether a class with a narrow spread passes depends on the host's load (`common::gate`): the
/// byte changes are read from the byte checks' items alone, every report is checked for
/// consistency (a timing item is behavioural and counts in its probe's class), and timing drift
/// is asserted on a server 30 ms slower, a margin no scheduling noise reaches.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drift_detects_each_change_class() {
    use common::FamilyMode;
    use rsh_lab::compiler::drift::{DriftClass, DriftReport, drift};
    let tmp = tmp();
    let root = tmp.path.as_path();
    let (corpus, src, s0) = family_reference(root, None).await;
    drop(s0);
    let timing = common::timing_enabled();
    let opts = rsh_lab::differ::DiffOptions {
        timing_alpha: 0.001,
        timing,
        ..Default::default()
    };
    let fresh = |mode: FamilyMode, label: &'static str| {
        let corpus = corpus.clone();
        async move {
            let env = ShiftEnv::new();
            let s = common::start_family_mode(env.clone(), None, mode).await;
            let t = common::write_target(root, &format!("family-{label}"), "A", s.addr, "web-f01");
            let d = cap(
                root,
                &corpus,
                &t,
                ConditionKind::Immediate,
                label,
                3,
                env.clone(),
            )
            .await;
            Captures::load(&[d]).unwrap()
        }
    };
    // Every probe compared; a probe's class is the most severe of its items, timing items
    // included, and those are behavioural.
    let consistent = |r: &DriftReport| {
        assert_eq!(r.compared, 9, "{:#?}", r.notes);
        assert_eq!(
            r.unchanged + r.by_class.values().sum::<usize>(),
            r.compared,
            "{r:#?}"
        );
        for p in &r.probes {
            let most = r
                .items
                .iter()
                .filter(|i| i.probe == p.probe)
                .map(|i| i.class)
                .max();
            assert_eq!(p.class, most, "{}: {:#?}", p.probe, r.items);
        }
        for i in r.items.iter().filter(|i| i.check == "timing") {
            assert_eq!(i.class, DriftClass::BehaviouralChange, "{i:#?}");
        }
    };
    // The class of a probe's byte changes (timing items left out).
    let classes = |r: &DriftReport, probe: &str| {
        r.items
            .iter()
            .filter(|i| i.probe == probe && i.check != "timing")
            .map(|i| i.class)
            .max()
    };
    let same = drift(&src, &fresh(FamilyMode::Normal, "same").await, &opts);
    consistent(&same);
    assert!(
        same.items.iter().all(|i| i.check == "timing"),
        "{:#?}",
        same.items
    );
    let content = drift(
        &src,
        &fresh(FamilyMode::ContentChange, "content").await,
        &opts,
    );
    consistent(&content);
    assert_eq!(
        classes(&content, "doc-alpha"),
        Some(DriftClass::ContentChange),
        "{:#?}",
        content.items
    );
    assert_eq!(classes(&content, "miss-git"), None, "{:#?}", content.items);
    let vary = drift(&src, &fresh(FamilyMode::RandomEtag, "vary").await, &opts);
    consistent(&vary);
    assert_eq!(
        classes(&vary, "doc-alpha"),
        Some(DriftClass::NewVariability),
        "{:#?}",
        vary.items
    );
    assert!(
        vary.items
            .iter()
            .any(|i| i.segment.as_deref().is_some_and(|s| s.contains("etag")))
    );
    let behaviour = drift(&src, &fresh(FamilyMode::HeaderOrder, "order").await, &opts);
    consistent(&behaviour);
    assert_eq!(
        classes(&behaviour, "miss-git"),
        Some(DriftClass::BehaviouralChange),
        "{:#?}",
        behaviour.items
    );
    let md = rsh_lab::compiler::drift::markdown(&behaviour);
    assert!(md.contains("behavioural-change"));
    // Identified, the report says what was compared with what and survives a round trip.
    let now = fresh(FamilyMode::HeaderOrder, "named").await;
    let mut named = DriftReport::default();
    named.merge(drift(&src, &now, &opts));
    named.identify(
        rsh_lab::compiler::drift::DriftProfile {
            id: "illustrative-family".into(),
            version: "1.0".into(),
            content_sha256: "ab".repeat(32),
            ..Default::default()
        },
        &[&src.captures],
        &[&now],
        timing,
        ShiftEnv::new().as_ref(),
    );
    assert!(
        named.drifted && !named.timing_compared || timing,
        "{named:#?}"
    );
    assert!(named.tool.starts_with("rsh-lab "));
    assert!(!named.generated_at.is_empty());
    assert!(!named.baseline.is_empty());
    assert_eq!(named.reference[0].id, "family-named");
    let text = serde_json::to_string(&named).unwrap();
    assert_eq!(serde_json::from_str::<DriftReport>(&text).unwrap(), named);
    let md = rsh_lab::compiler::drift::markdown(&named);
    assert!(md.contains("Profile illustrative-family"), "{md}");
    assert!(md.contains("Compared with family-named"), "{md}");
    if !timing {
        assert!(same.items.is_empty(), "{:#?}", same.items);
        eprintln!("skip: timing drift on a slower server (RSH_LAB_TIMING is not set)");
        return;
    }
    // Same bytes 30 ms later: no byte change, and the one class with enough samples for a test
    // of its own (`unknown-path`: 16 reference answers, 12 fresh) fails it for each member. The
    // `/docs/` probes are one-probe classes (4 against 3 answers) that only the omnibus test
    // covers, and drift reports class tests only.
    let slow = drift(&src, &fresh(FamilyMode::Slow, "slow").await, &opts);
    consistent(&slow);
    assert!(
        slow.items.iter().all(|i| i.check == "timing"),
        "{:#?}",
        slow.items
    );
    let mut timed: Vec<&str> = slow.items.iter().map(|i| i.probe.as_str()).collect();
    timed.sort_unstable();
    assert_eq!(
        timed,
        ["miss-admin", "miss-backup", "miss-git", "miss-old-page"],
        "{:#?}",
        slow.items
    );
}

const EARLY: &str = r#"  - id: get-root
    steps:
      - send: 'GET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: post-withheld-body
    steps:
      - send: 'POST / HTTP/1.1\r\nHost: {{target.host}}\r\nContent-Length: 9\r\nExpect: 100-continue\r\n\r\n'
      - recv: { until: idle, idle_ms: 300, timeout_ms: 3000 }
      - send: 'name=test'
      - recv: { until: close, timeout_ms: 5000 }
"#;

/// A reference that answers before the body: the route answers on the head, and the body's
/// fate (drained before the close, or the connection closed at once) comes from the captures.
async fn early_answer_round_trip(drain: bool) {
    let tmp = tmp();
    let root = tmp.path.as_path();
    let env = ShiftEnv::new();
    let corpus = common::write_set(root, "early", EARLY);
    let s = common::start_early(env.clone(), drain).await;
    let t = common::write_target(root, "early", "A", s.addr, "web-e01");
    let dirs = vec![
        cap(
            root,
            &corpus,
            &t,
            ConditionKind::Immediate,
            "immediate",
            5,
            env.clone(),
        )
        .await,
    ];
    let an = analyze(&Captures::load(&dirs).unwrap(), &AnalyzeOptions::default()).unwrap();
    assert!(an.verdict.ok, "{:#?}", an.issues);
    let path = root.join("analysis.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&an).unwrap()).unwrap();
    let src = Source::load(&path, &dirs).unwrap();
    let sys: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let c = compile(std::slice::from_ref(&src), &config(), sys.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let routes: String = c
        .files
        .iter()
        .filter(|(k, _)| k.starts_with("routes/"))
        .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
        .collect();
    let fate = if drain { "drain" } else { "ignore" };
    assert!(
        routes.contains(&format!("before_body:\n    body: {fate}"))
            || routes.contains(&format!("before_body: {{ body: {fate} }}")),
        "{routes}"
    );
    assert_eq!(routes.matches("before_body").count(), 1, "{routes}");
    let out = root.join("bundle");
    write_bundle(&c, &out).unwrap();
    let b = build(
        &out,
        std::slice::from_ref(&src),
        &build_opts(&corpus, &root.join("replica")),
        sys,
    )
    .await
    .unwrap();
    assert_bytes_gate(&b);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_answer_with_drained_body() {
    early_answer_round_trip(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_answer_with_ignored_body() {
    early_answer_round_trip(false).await;
}

const STALLED: &str = r#"  - id: get-root
    tags: ["class:one"]
    steps:
      - send: 'GET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: post-stalled
    tags: ["class:one"]
    steps:
      - send: 'POST / HTTP/1.1\r\nHost: {{target.host}}\r\nContent-Length: 30\r\n\r\na=1'
      - recv: { until: close, timeout_ms: 8000 }
"#;

/// An answer that comes only when the reference's own body timer expires is not a response
/// time and is not an answer on the head: the replica's own body timer brings it out, and
/// its second of waiting is in no latency class.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_on_a_server_timer_is_no_latency_sample() {
    let tmp = tmp();
    let root = tmp.path.as_path();
    let env = ShiftEnv::new();
    let corpus = common::write_set(root, "stalled", STALLED);
    let s = common::start_body_timeout(env.clone()).await;
    let t = common::write_target(root, "stalled", "A", s.addr, "web-s01");
    let dirs = vec![
        cap(
            root,
            &corpus,
            &t,
            ConditionKind::Immediate,
            "immediate",
            3,
            env.clone(),
        )
        .await,
    ];
    let an = analyze(&Captures::load(&dirs).unwrap(), &AnalyzeOptions::default()).unwrap();
    assert!(an.verdict.ok, "{:#?}", an.issues);
    let path = root.join("analysis.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&an).unwrap()).unwrap();
    let src = Source::load(&path, &dirs).unwrap();
    let sys: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let mut cfg = config();
    cfg.partial = true;
    let c = compile(std::slice::from_ref(&src), &cfg, sys.clone())
        .await
        .unwrap();
    let stalled = c
        .report
        .probes
        .iter()
        .find(|p| p.probe == "post-stalled")
        .unwrap();
    assert_ne!(stalled.tier, "failed", "{stalled:?}");
    assert!(
        c.routes.iter().all(|r| r.before_body.is_none()),
        "no route answers on the head"
    );
    let profile: ProfileSpec =
        rsh_profile::spec::from_yaml("profile.yaml", &c.files["profile.yaml"])
            .unwrap_or_else(|e| panic!("{e:?}"));
    let limit = common::BODY_TIMEOUT.as_micros() as u64;
    for (name, model) in &profile.latency.classes {
        let slowest = match model {
            DistributionSpec::QuantilesUs(v) => v.iter().copied().max(),
            DistributionSpec::FixedUs(v) => Some(*v),
            _ => None,
        };
        assert!(slowest.is_some_and(|v| v < limit), "{name}: {model:?}");
    }
    let out = root.join("bundle");
    write_bundle(&c, &out).unwrap();
    let b = build(
        &out,
        std::slice::from_ref(&src),
        &build_opts(&corpus, &root.join("replica")),
        sys.clone(),
    )
    .await
    .unwrap();
    assert_bytes_gate(&b);
    // The timer answers what it cuts, whatever was asked: a request nobody captured stalls to
    // the same answer, not to the answer its method and target would get.
    let replica = rsh_lab::compiler::build::serve(&out, &[], None, None, sys)
        .await
        .unwrap();
    for request in [
        "POST /never-captured HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\nab",
        "PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 2000\r\n\r\n",
    ] {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut c = tokio::net::TcpStream::connect(replica.addr())
            .await
            .unwrap();
        c.write_all(request.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(common::BODY_TIMEOUT * 4, c.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert!(
            got.starts_with(b"HTTP/1.1 408 "),
            "{request:?}: {:?}",
            String::from_utf8_lossy(&got)
        );
    }
}

const TIMED: &str = r#"  - id: plain
    tags: ["class:fast"]
    steps:
      - send: 'GET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: plain-again
    tags: ["class:fast-again"]
    steps:
      - send: 'GET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: flagged
    tags: ["class:slow"]
    steps:
      - send: 'GET / HTTP/1.1\r\nHost: {{target.host}}\r\nX-Slow: 1\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
"#;

/// Median of sorted samples (upper median).
fn median(sorted: &[u64]) -> u64 {
    sorted.get(sorted.len() / 2).copied().unwrap_or(0)
}

/// The same answer given at two speeds to two kinds of request is two routes, each with its
/// latency class; identical requests in two classes stay one route. The compiled latency model
/// is the reference's own first-byte times, class by class, and the replica answers each class
/// at its own speed.
///
/// The speeds (2 and 30 ms) are far apart so that the assertions hold under any load the host
/// may carry: the compiled model is compared sample for sample, and the replayed medians only
/// have to fall on the right side of the midpoint between the two speeds, about 14 ms from
/// either. The timing family's own verdict is not asserted (`common::gate`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answers_given_at_different_speeds_keep_their_latency() {
    if !common::timing_enabled() {
        eprintln!("skip: replayed latencies (RSH_LAB_TIMING is not set)");
        return;
    }
    let tmp = tmp();
    let root = tmp.path.as_path();
    let env = ShiftEnv::new();
    let corpus = common::write_set(root, "timed", TIMED);
    let s = common::start_timed(env.clone()).await;
    let t = common::write_target(root, "timed", "A", s.addr, "web-t01");
    let dirs = vec![
        cap(
            root,
            &corpus,
            &t,
            ConditionKind::Immediate,
            "immediate",
            10,
            env.clone(),
        )
        .await,
    ];
    let an = analyze(&Captures::load(&dirs).unwrap(), &AnalyzeOptions::default()).unwrap();
    assert!(an.verdict.ok, "{:#?}", an.issues);
    let path = root.join("analysis.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&an).unwrap()).unwrap();
    let src = Source::load(&path, &dirs).unwrap();
    let sys: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let c = compile(std::slice::from_ref(&src), &config(), sys.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let routes: String = c
        .files
        .iter()
        .filter(|(k, _)| k.starts_with("routes/"))
        .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
        .collect();
    assert_eq!(routes.matches("latency: slow").count(), 1, "{routes}");
    // The identical requests of two classes are one route, answering with both classes'
    // samples pooled.
    assert_eq!(
        routes.matches("latency: pool.fast.fast-again").count(),
        1,
        "identical requests stay one route: {routes}"
    );
    assert_eq!(routes.matches("latency:").count(), 2, "{routes}");
    assert!(
        c.report
            .warnings
            .iter()
            .any(|w| w.contains("latency class fast") && w.contains("merged")),
        "{:?}",
        c.report.warnings
    );
    // The compiled latency model is the reference's first-byte times, per latency class: the
    // slow answers alone, the fast answers of both classes pooled, nothing else.
    let reference = |classes: &[&str]| -> Vec<u64> {
        let mut v: Vec<u64> = src
            .analysis
            .probes
            .iter()
            .filter(|p| classes.contains(&p.route_class.as_str()))
            .flat_map(|p| {
                p.responses
                    .iter()
                    .flat_map(|r| r.response_us.iter().copied())
            })
            .collect();
        v.sort_unstable();
        v
    };
    let slow = reference(&["slow"]);
    let fast = reference(&["fast", "fast-again"]);
    assert_eq!((slow.len(), fast.len()), (10, 20));
    let profile: ProfileSpec =
        rsh_profile::spec::from_yaml("profile.yaml", &c.files["profile.yaml"])
            .unwrap_or_else(|e| panic!("{e:?}"));
    let model = &profile.latency.classes;
    assert_eq!(
        model.keys().map(String::as_str).collect::<Vec<_>>(),
        ["pool.fast.fast-again", "slow"],
        "{model:#?}"
    );
    assert_eq!(model["slow"], DistributionSpec::QuantilesUs(slow.clone()));
    assert_eq!(
        model["pool.fast.fast-again"],
        DistributionSpec::QuantilesUs(fast.clone())
    );
    // The reference waited 30 ms before a slow answer and 2 ms before a fast one.
    let (ref_slow, ref_fast) = (median(&slow), median(&fast));
    assert!(
        ref_slow.saturating_sub(ref_fast) >= 20_000,
        "slow {slow:?}, fast {fast:?}"
    );
    let out = root.join("bundle");
    write_bundle(&c, &out).unwrap();
    let opts = build_opts(&corpus, &root.join("replica"));
    let b = build(&out, std::slice::from_ref(&src), &opts, sys)
        .await
        .unwrap();
    assert_bytes_gate(&b);
    // Every answer was timed on both sides, class by class, and the omnibus test covers the
    // three classes.
    let d = &b.diffs[0];
    let class = |name: &str| {
        d.timing
            .iter()
            .find(|t| t.class == name)
            .unwrap_or_else(|| panic!("no timing class {name}: {:#?}", d.timing))
    };
    assert_eq!(d.timing.len(), 3, "{:#?}", d.timing);
    let reps = usize::try_from(opts.reps).unwrap();
    for name in ["fast", "fast-again", "slow"] {
        let t = class(name);
        assert_eq!((t.reference_n, t.candidate_n), (10, reps), "{t:#?}");
        assert_eq!(
            b.report.residuals_by_class_us.get(name).map(|(n, _)| *n),
            Some(reps),
            "every answer paired with its target: {:?}",
            b.report.residuals_by_class_us
        );
    }
    assert_eq!(
        d.timing_procedure
            .as_ref()
            .and_then(|p| p.omnibus.as_ref())
            .map(|o| o.strata),
        Some(3),
        "{:#?}",
        d.timing_procedure
    );
    // Replayed, each class keeps its speed: its median first byte lies on its own side of the
    // midpoint between the reference's two speeds.
    let mid = ref_slow.midpoint(ref_fast);
    let replayed = |name: &str| class(name).candidate_median_us;
    assert!(
        replayed("slow") > mid,
        "slow answered at {} µs, fast reference {ref_fast} µs, slow reference {ref_slow} µs: {:#?}",
        replayed("slow"),
        d.timing
    );
    for name in ["fast", "fast-again"] {
        assert!(
            replayed(name) < mid,
            "{name} answered at {} µs, fast reference {ref_fast} µs, slow reference {ref_slow} µs: {:#?}",
            replayed(name),
            d.timing
        );
    }
}

const MIXED: &str = r#"  - id: miss-a
    tags: ["class:miss"]
    steps:
      - send: 'GET /gone-a?z=1 HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: miss-b
    tags: ["class:miss"]
    steps:
      - send: 'GET /gone-b?y=2 HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: miss-c
    tags: ["class:miss"]
    steps:
      - send: 'GET /gone-c?x=3 HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: miss-d
    tags: ["class:miss"]
    steps:
      - send: 'GET /gone-d?w=4 HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: mixed-x1
    tags: ["class:mixed"]
    steps:
      - send: 'GET /docs/x?v=1 HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: mixed-x2
    tags: ["class:mixed"]
    steps:
      - send: 'GET /docs/x?v=2 HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: mixed-x3
    tags: ["class:mixed"]
    steps:
      - send: 'GET /docs/x?v=3 HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: mixed-x4
    tags: ["class:mixed"]
    steps:
      - send: 'GET /docs/x?v=4 HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: mixed-m1
    tags: ["class:mixed"]
    steps:
      - send: 'GET /lost-1?v=1 HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: mixed-m2
    tags: ["class:mixed"]
    steps:
      - send: 'GET /lost-2?v=2 HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: docs-y
    steps:
      - send: 'GET /docs/y?k=1 HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
"#;

/// A family answered two ways is proposed again per path; the more specific rule takes
/// precedence over a broader one accepted before it; a broad rule lists the probes it would
/// mispredict.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_family_answered_two_ways_is_proposed_per_path() {
    let tmp = tmp();
    let root = tmp.path.as_path();
    let env = ShiftEnv::new();
    let corpus = common::write_set(root, "mixed", MIXED);
    let s = common::start_family_mode(env.clone(), None, common::FamilyMode::QueryIgnored).await;
    let t = common::write_target(root, "mixed", "A", s.addr, "web-f01");
    let c = cap(
        root,
        &corpus,
        &t,
        ConditionKind::Immediate,
        "immediate",
        4,
        env.clone(),
    )
    .await;
    let dirs = vec![c];
    let an = analyze(&Captures::load(&dirs).unwrap(), &AnalyzeOptions::default()).unwrap();
    assert!(an.verdict.ok, "{:#?}", an.issues);
    let path = root.join("mixed-analysis.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&an).unwrap()).unwrap();
    let src = Source::load(&path, &dirs).unwrap();
    let sys: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let c = compile(std::slice::from_ref(&src), &config(), sys)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let props = &c.report.proposals;
    let find = |f: &str| {
        props
            .iter()
            .find(|p| p.kind == "class" && p.family == f)
            .unwrap_or_else(|| panic!("no proposal {f}: {props:#?}"))
    };
    let miss = find("miss");
    assert!(miss.accepted, "{miss:#?}");
    let whole = find("mixed");
    assert!(!whole.accepted, "{whole:#?}");
    let part = find("mixed path /docs/x");
    assert!(part.accepted, "{part:#?}");
    assert_eq!(part.members.len(), 4);
    // The /lost-<n> members are one per path: no part of their own.
    assert_eq!(props.iter().filter(|p| p.kind == "class").count(), 3);
    // The part rule comes before the broader rule accepted earlier.
    let pos = |id: &str| c.routes.iter().position(|r| r.id == id).unwrap();
    assert!(pos(&part.route) < pos(&miss.route), "{:#?}", c.routes);
    // `/docs/y?k=1` keeps its exact route; the broad rule would answer it with a 404.
    assert_eq!(miss.exceptions, vec!["mixed/docs-y#0".to_owned()]);
    assert!(part.exceptions.is_empty());
}

const HEADS: &str = r#"  - id: get-root
    steps:
      - send: 'GET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: two-empty-lines
    steps:
      - send: '\r\n\r\nGET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: twenty-empty-lines
    steps:
      - send: 'LINESGET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n'
      - recv: { until: close, timeout_ms: 5000 }
  - id: unfinished-line
    steps:
      - send: 'GET /slow HT'
      - recv: { until: close, timeout_ms: 5000 }
  - id: unfinished-head
    steps:
      - send: 'GET /slow HTTP/1.1\r\nHost: {{target.host}}\r\n'
      - recv: { until: close, timeout_ms: 5000 }
"#;

/// The connection policy takes a limit on leading empty lines and an answer to a header
/// timeout from the captures, and the replica then answers every probe as the server did.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_limits_and_the_header_timeout_answer_are_derived() {
    let tmp = tmp();
    let root = tmp.path.as_path();
    let env = ShiftEnv::new();
    let corpus = common::write_set(root, "heads", &HEADS.replace("LINES", &"\\r\\n".repeat(20)));
    let s = common::start_headed(env.clone()).await;
    let t = common::write_target(root, "heads", "A", s.addr, "web-h01");
    let dirs = vec![
        cap(
            root,
            &corpus,
            &t,
            ConditionKind::Immediate,
            "immediate",
            3,
            env.clone(),
        )
        .await,
    ];
    let an = analyze(&Captures::load(&dirs).unwrap(), &AnalyzeOptions::default()).unwrap();
    assert!(an.verdict.ok, "{:#?}", an.issues);
    let path = root.join("analysis.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&an).unwrap()).unwrap();
    let src = Source::load(&path, &dirs).unwrap();
    let sys: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let c = compile(std::slice::from_ref(&src), &config(), sys.clone())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let profile: ProfileSpec =
        rsh_profile::spec::from_yaml("profile.yaml", &c.files["profile.yaml"])
            .unwrap_or_else(|e| panic!("{e:?}"));
    let policy = &profile.connection_policy;
    let why = &c.report.warnings;
    assert_eq!(policy["limits"]["max_leading_empty_lines"], 2, "{why:#?}");
    let header = &policy["timeouts"]["header"];
    assert_eq!(header["on_fire"]["type"], "delegate", "{policy:#}");
    let after = header["after_ms"].as_u64().unwrap();
    let real = u64::try_from(common::HEADER_TIMEOUT.as_millis()).unwrap();
    assert!(after.abs_diff(real) < 250, "{after} ms");
    assert_eq!(
        policy["timeouts"]["header_before_request_line"]["type"], "close",
        "{policy:#}"
    );
    let out = root.join("bundle");
    write_bundle(&c, &out).unwrap();
    let opts = build_opts(&corpus, &root.join("replica"));
    let b = build(&out, std::slice::from_ref(&src), &opts, sys)
        .await
        .unwrap();
    assert_bytes_gate(&b);
    assert_eq!(b.report.sets[0].probes, 5, "{:#?}", b.report);
}
