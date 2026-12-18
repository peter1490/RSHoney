//! Hostile input for the profile compiler: arbitrary analysis JSON (mutations of a real one,
//! and raw bytes) and arbitrary capture bytes. The compiler must never panic: it returns a
//! loadable bundle or a typed error.

mod common;

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use proptest::prelude::*;
use rsh_base::{Env, SystemEnv};
use rsh_lab::analysis::model::Analysis;
use rsh_lab::analysis::{AnalyzeOptions, analyze};
use rsh_lab::capture::model::{Condition, ConditionKind};
use rsh_lab::capture::view::Captures;
use rsh_lab::capture::{CaptureOptions, capture};
use rsh_lab::compiler::{CompilerConfig, Source, compile};

struct Fixture {
    analysis: serde_json::Value,
    captures: Captures,
    dirs: Vec<PathBuf>,
    _tmp: tempfile::TempDir,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let env = common::ShiftEnv::new();
            let corpus = common::write_corpus(root);
            let a = common::start("web-a01", 10, env.clone(), common::Faults::default()).await;
            let ta = common::write_target(root, "ref-a", "A", a.addr, "web-a01");
            let b = common::start("web-b07", 900, env.clone(), common::Faults::default()).await;
            let tb = common::write_target(root, "ref-b", "B", b.addr, "web-b07");
            let set = rsh_lab::corpus::load_set(&corpus).unwrap();
            let mut dirs = Vec::new();
            for (t, kind, label) in [
                (&ta, ConditionKind::Immediate, "i"),
                (&tb, ConditionKind::PersonaVariant, "b"),
            ] {
                let mut o = CaptureOptions::new(Condition {
                    kind,
                    label: label.into(),
                    note: None,
                });
                o.reps = 3;
                let target = rsh_lab::target::load_target(t).unwrap();
                let e: Arc<dyn Env> = env.clone();
                dirs.push(
                    capture(&set, &target, &o, e, &root.join("captures"))
                        .await
                        .unwrap(),
                );
            }
            let captures = Captures::load(&dirs).unwrap();
            let an = analyze(&captures, &AnalyzeOptions::default()).unwrap();
            assert!(an.verdict.ok);
            Fixture {
                analysis: serde_json::to_value(&an).unwrap(),
                captures,
                dirs,
                _tmp: tmp,
            }
        })
    })
}

fn config() -> CompilerConfig {
    let mut c = CompilerConfig::default();
    c.profile.vendor = Some("lab".into());
    c.profile.name = Some("lab-demo".into());
    c.profile.version = Some("2.4".into());
    c.profile.build = Some("test".into());
    c
}

/// Compiles; a success must be a bundle the real loader accepts.
fn compile_checked(analysis: Analysis, captures: Captures, partial: bool) {
    let f = fixture();
    let src = Source {
        analysis,
        captures,
        analysis_path: None,
        capture_dirs: f.dirs.clone(),
    };
    let mut cfg = config();
    cfg.partial = partial;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    if let Ok(c) = rt.block_on(compile(std::slice::from_ref(&src), &cfg, env)) {
        rsh_profile::Bundle::from_files(c.files.clone(), &rsh_profile::LoadOptions::default())
            .unwrap();
    }
}

fn leaves(v: &serde_json::Value, path: String, out: &mut Vec<String>) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, x) in m {
                leaves(
                    x,
                    format!("{path}/{}", k.replace('~', "~0").replace('/', "~1")),
                    out,
                );
            }
        }
        serde_json::Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                leaves(x, format!("{path}/{i}"), out);
            }
        }
        _ => out.push(path),
    }
}

fn scalar() -> impl Strategy<Value = serde_json::Value> {
    prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::from),
        any::<i64>().prop_map(serde_json::Value::from),
        any::<u64>().prop_map(serde_json::Value::from),
        (-1e9f64..1e9).prop_map(serde_json::Value::from),
        ".{0,40}".prop_map(serde_json::Value::from),
        prop::collection::vec(any::<u8>(), 0..24)
            .prop_map(|b| serde_json::Value::from(String::from_utf8_lossy(&b).into_owned())),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    #[test]
    fn mutated_analysis_never_panics(muts in prop::collection::vec((any::<prop::sample::Index>(), scalar()), 1..6), partial in any::<bool>()) {
        let f = fixture();
        let mut v = f.analysis.clone();
        let mut paths = Vec::new();
        leaves(&v, String::new(), &mut paths);
        for (idx, val) in muts {
            let p = idx.get(&paths);
            if let Some(slot) = v.pointer_mut(p) {
                *slot = val;
            }
        }
        if let Ok(an) = serde_json::from_value::<Analysis>(v) {
            compile_checked(an, f.captures.clone(), partial);
        }
    }

    #[test]
    fn arbitrary_analysis_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let f = fixture();
        if let Ok(an) = serde_json::from_slice::<Analysis>(&bytes) {
            compile_checked(an, f.captures.clone(), true);
        }
    }

    #[test]
    fn arbitrary_capture_bytes_never_panic(
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<bool>(), prop::collection::vec(any::<u8>(), 0..300)), 1..5),
        partial in any::<bool>(),
    ) {
        let f = fixture();
        let an: Analysis = serde_json::from_value(f.analysis.clone()).unwrap();
        let mut caps = f.captures.clone();
        for (idx, rx, bytes) in edits {
            let i = idx.index(caps.runs.len());
            if let Some(r) = caps.runs.get_mut(i) {
                if rx { r.rx = bytes; } else { r.tx = bytes; }
            }
        }
        compile_checked(an, caps, partial);
    }

    #[test]
    fn truncated_and_flipped_responses_never_panic(cuts in prop::collection::vec((any::<prop::sample::Index>(), any::<prop::sample::Index>(), any::<u8>()), 1..6)) {
        let f = fixture();
        let an: Analysis = serde_json::from_value(f.analysis.clone()).unwrap();
        let mut caps = f.captures.clone();
        for (run, at, b) in cuts {
            let i = run.index(caps.runs.len());
            if let Some(r) = caps.runs.get_mut(i) && !r.rx.is_empty() {
                let k = at.index(r.rx.len());
                if b % 2 == 0 { r.rx.truncate(k); } else if let Some(x) = r.rx.get_mut(k) { *x ^= b; }
            }
        }
        compile_checked(an, caps, true);
    }
}

#[test]
fn the_unmutated_fixture_compiles() {
    let f = fixture();
    let an: Analysis = serde_json::from_value(f.analysis.clone()).unwrap();
    let src = Source {
        analysis: an,
        captures: f.captures.clone(),
        analysis_path: None,
        capture_dirs: f.dirs.clone(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let c = rt
        .block_on(compile(std::slice::from_ref(&src), &config(), env))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(c.routes.len(), 2);
}
