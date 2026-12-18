//! Property tests: arbitrary evidence and operations never panic, keep the invariants, and
//! stay within the caps; decoders survive arbitrary bytes.

mod common;

use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_cluster::*;

const KINDS: [EvidenceKind; 20] = [
    EvidenceKind::HoneytokenIssued,
    EvidenceKind::HoneytokenUsed,
    EvidenceKind::PayloadHash,
    EvidenceKind::WebshellSecret,
    EvidenceKind::CallbackAddress,
    EvidenceKind::CallbackDomain,
    EvidenceKind::DroppedFileName,
    EvidenceKind::TlsClient,
    EvidenceKind::SshClient,
    EvidenceKind::Http2Client,
    EvidenceKind::HttpHeaderOrder,
    EvidenceKind::TcpClient,
    EvidenceKind::ToolIdentity,
    EvidenceKind::Behaviour,
    EvidenceKind::BehaviourBand,
    EvidenceKind::BehaviourHash,
    EvidenceKind::Address,
    EvidenceKind::Network,
    EvidenceKind::AutonomousSystem,
    EvidenceKind::HostingClass,
];

/// Values from a small alphabet so that sources collide, plus empty, invalid UTF-8,
/// whitespace and control bytes.
fn value() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(Vec::new()),
        Just(b"   ".to_vec()),
        Just(vec![0xff, 0xfe]),
        Just(vec![0xc3, 0x28, 0x00]),
        Just(b"10.0.0.1".to_vec()),
        Just(b"2001:db8::1".to_vec()),
        Just(b"198.51.100.0/24".to_vec()),
        Just(b"../../etc/passwd".to_vec()),
        prop::collection::vec(
            prop_oneof![Just(b'a'), Just(b'B'), Just(b'.'), Just(0x80u8)],
            0..4
        ),
        prop::collection::vec(any::<u8>(), 0..40),
    ]
}

fn prior() -> impl Strategy<Value = Option<f64>> {
    prop_oneof![
        Just(None),
        Just(Some(f64::NAN)),
        Just(Some(f64::INFINITY)),
        Just(Some(-1.0)),
        Just(Some(0.5)),
        (0.0f64..0.02).prop_map(Some),
    ]
}

#[derive(Clone, Debug)]
enum Step {
    Observe {
        source: u8,
        secs: u32,
        items: Vec<(usize, Vec<u8>, Option<f64>)>,
        behaviour: Option<(Vec<Vec<u8>>, Vec<u64>)>,
        activity: Option<(Vec<String>, Vec<String>, u8)>,
    },
    Pin(u8, u8, bool),
    Link(u8, u8, bool),
    Merge(u8, u8),
    Split(u8, u8),
    Name(u8, String),
    Undo(u8),
    Settle,
    Maintain(u32),
}

fn step() -> impl Strategy<Value = Step> {
    let observe = (
        0u8..12,
        0u32..5_000_000,
        prop::collection::vec((0usize..KINDS.len(), value(), prior()), 0..6),
        prop::option::of((
            prop::collection::vec(value(), 0..12),
            prop::collection::vec(
                prop_oneof![Just(0u64), Just(u64::MAX), 0u64..100_000],
                0..12,
            ),
        )),
        prop::option::of((
            prop::collection::vec("[A-Za-z0-9-]{0,12}", 0..3),
            prop::collection::vec("\\PC{0,8}", 0..3),
            0u8..6,
        )),
    )
        .prop_map(|(source, secs, items, behaviour, activity)| Step::Observe {
            source,
            secs,
            items,
            behaviour,
            activity,
        });
    prop_oneof![
        6 => observe,
        1 => (0u8..12, 0u8..12, any::<bool>()).prop_map(|(a, b, t)| Step::Pin(a, b, t)),
        1 => (0u8..12, 0u8..12, any::<bool>()).prop_map(|(a, b, t)| Step::Link(a, b, t)),
        1 => (0u8..12, 0u8..12).prop_map(|(a, b)| Step::Merge(a, b)),
        1 => (0u8..12, 0u8..12).prop_map(|(a, b)| Step::Split(a, b)),
        1 => (0u8..12, "\\PC{0,20}").prop_map(|(a, n)| Step::Name(a, n)),
        1 => (0u8..8).prop_map(Step::Undo),
        1 => Just(Step::Settle),
        1 => (0u32..90).prop_map(Step::Maintain),
    ]
}

fn s(i: u8) -> SourceId {
    src(&format!("s{i}"))
}

fn stage(i: u8) -> Option<Stage> {
    [
        Stage::Check,
        Stage::Trigger,
        Stage::PayloadDelivery,
        Stage::Execution,
        Stage::Interactive,
    ]
    .get(usize::from(i))
    .copied()
}

fn run(c: &mut Clusterer, step: Step) {
    let op = |a| AnalystOp::new("prop", "test", a);
    let actor_of = |c: &Clusterer, i: u8| c.actor_of(&s(i)).cloned();
    match step {
        Step::Observe {
            source,
            secs,
            items,
            behaviour,
            activity,
        } => {
            let mut o = obs(&format!("s{source}"), u64::from(secs));
            for (k, v, p) in items {
                let kind = KINDS[k % KINDS.len()];
                o = o.with_fingerprint(kind, Value::bytes(v), p);
            }
            if let Some((seq, gaps)) = behaviour {
                o = o.with_behaviour(seq.into_iter().map(Value::bytes), gaps);
            }
            if let Some((vulns, tools, st)) = activity {
                o = o.with_activity(Activity {
                    vulns,
                    tools,
                    stage: stage(st),
                    ..Activity::default()
                });
            }
            let _ = c.ingest(o);
        }
        Step::Pin(a, b, together) => {
            let action = if together {
                AnalystAction::PinTogether { a: s(a), b: s(b) }
            } else {
                AnalystAction::PinApart { a: s(a), b: s(b) }
            };
            let _ = c.apply(op(action));
        }
        Step::Link(a, b, confirm) => {
            let action = if confirm {
                AnalystAction::ConfirmLink { a: s(a), b: s(b) }
            } else {
                AnalystAction::RejectLink { a: s(a), b: s(b) }
            };
            let _ = c.apply(op(action));
        }
        Step::Merge(a, b) => {
            if let (Some(x), Some(y)) = (actor_of(c, a), actor_of(c, b)) {
                let _ = c.apply(op(AnalystAction::Merge { actors: vec![x, y] }));
            }
        }
        Step::Split(a, b) => {
            if let Some(x) = actor_of(c, a) {
                let _ = c.apply(op(AnalystAction::Split {
                    actor: x,
                    sources: vec![s(b)],
                    name: None,
                }));
            }
        }
        Step::Name(a, n) => {
            if let Some(x) = actor_of(c, a) {
                let _ = c.apply(op(AnalystAction::Name {
                    actor: x,
                    name: Some(n),
                }));
            }
        }
        Step::Undo(i) => {
            let log = c.op_log();
            if let Some(r) = log.get(usize::from(i) % log.len().max(1)) {
                let id = r.id.clone();
                let _ = c.undo(&id, "prop", "undo");
            }
        }
        Step::Settle => {
            c.settle(None);
        }
        Step::Maintain(days) => {
            let _ = c.execute(Command::Maintain {
                at: at(u64::from(days) * 86_400),
            });
        }
    }
}

fn small_caps() -> ClusterConfig {
    let mut cfg = ClusterConfig::default();
    cfg.limits.max_evidence_per_source = 16;
    cfg.limits.max_links_per_source = 6;
    cfg.limits.max_indexed_values = 64;
    cfg.limits.max_items_per_observation = 5;
    cfg.limits.max_component_sources = 6;
    cfg.limits.max_value_len = 32;
    cfg.clustering.max_sources_before_review = 4;
    cfg
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_histories_keep_invariants(steps in prop::collection::vec(step(), 1..40)) {
        let mut c = engine_with(small_caps());
        for st in steps {
            run(&mut c, st);
            check_invariants(&c);
        }
        let stats = c.stats();
        prop_assert!(stats.indexed_values <= 64);
        for src in c.sources() {
            prop_assert!(c.evidence_count(src) <= 16);
            prop_assert!(c.neighbours(src).len() <= 6);
        }
        // Explanations and profiles work on whatever state results.
        for a in c.actors() {
            let x = c.explain_actor(&a.id);
            prop_assert!(x.is_some());
            prop_assert!(c.profile(&a.id, &[]).is_some());
        }
        for i in 0..4u8 {
            let _ = c.explain_pair(&s(i), &s(i + 1));
        }
        // Snapshot round trip of arbitrary state.
        let bytes = c.snapshot().to_bytes().unwrap();
        let r = Clusterer::restore(small_caps(), env(), Snapshot::from_bytes(&bytes).unwrap()).unwrap();
        prop_assert_eq!(r.partition(), c.partition());
    }

    #[test]
    fn default_caps_survive_arbitrary_histories(steps in prop::collection::vec(step(), 1..30)) {
        let mut c = engine();
        for st in steps {
            run(&mut c, st);
        }
        c.settle(None);
        check_invariants(&c);
    }

    #[test]
    fn decoders_survive_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(snap) = Snapshot::from_bytes(&bytes) {
            let _ = Clusterer::restore(ClusterConfig::default(), env(), snap);
        }
        let _ = serde_json::from_slice::<Observation>(&bytes);
        let _ = serde_json::from_slice::<Command>(&bytes);
        let _ = serde_json::from_slice::<JournalEntry>(&bytes);
        if let Ok(cfg) = serde_json::from_slice::<ClusterConfig>(&bytes) {
            let _ = cfg.validate();
        }
    }

    #[test]
    fn json_shaped_observations_never_panic(
        source in "\\PC{0,300}",
        kind in prop::sample::select(vec![
            "payload_hash", "behaviour", "behaviour_band", "behaviour_hash", "address", "network", "nope",
        ]),
        value in "\\PC{0,64}",
        hex in "[0-9a-fA-FxZ]{0,20}",
        prior in prop::sample::select(vec!["null", "0.5", "-3", "1e308", "\"x\""]),
        millis in any::<u64>(),
    ) {
        let text = format!(
            r#"{{"source":{source:?},"at":{millis},"event":"e","items":[
                {{"kind":"{kind}","value":{value:?},"prior_frequency":{prior},"at":{millis},"event":"e"}},
                {{"kind":"{kind}","value":{{"hex":"{hex}"}},"at":0,"event":""}}]}}"#
        );
        if let Ok(o) = serde_json::from_str::<Observation>(&text) {
            let mut c = engine();
            let _ = c.ingest(o);
            check_invariants(&c);
        }
    }

    #[test]
    fn arbitrary_configurations_are_validated_or_work(
        join in prop_oneof![Just(f64::NAN), Just(-1.0), Just(2.0), 0.0f64..1.0],
        cohesion in prop_oneof![Just(f64::NAN), 0.0f64..1.0],
        full_until in 0u32..50,
        zero_at in 0u32..60,
        infra_cap in prop_oneof![Just(f64::INFINITY), 0.0f64..1.0],
    ) {
        let mut cfg = ClusterConfig::default();
        cfg.clustering.join_threshold = join;
        cfg.clustering.cohesion_threshold = cohesion;
        cfg.artifact.payload_hash.discount.full_until = full_until;
        cfg.artifact.payload_hash.discount.zero_at = zero_at;
        cfg.infrastructure.class_cap = infra_cap;
        match Clusterer::new(cfg, env()) {
            Err(_) => {}
            Ok(mut c) => {
                for i in 0..6 {
                    let _ = c.ingest(obs(&format!("c{i}"), i).with(EvidenceKind::PayloadHash, "p").with_ip("192.0.2.1".parse().unwrap()));
                }
                c.settle(None);
                check_invariants(&c);
            }
        }
    }
}

/// The minimal case CI found (`cc 166c42be…` in `props.proptest-regressions`), replayed as a
/// plain test: one source fills its evidence while two behaviour sketches arrive; the
/// sketches used to be held on top of the cap (17 values for a cap of 16).
#[test]
fn ci_case_sketches_on_a_full_source_stay_within_the_cap() {
    let item = |k: usize, v: &[u8], p: Option<f64>| (k, v.to_vec(), p);
    let observe = |items, behaviour| Step::Observe {
        source: 10,
        secs: 0,
        items,
        behaviour,
        activity: None,
    };
    let address = b"\x20\x0d\xf1\x65\xec\xf8\xe9\xf8\xb2\x84\x11\xc8\xed\x6d\x48\xb7\x1b\x80\xac\x53\x52\x69\xf2\x3d\x79\xf9\x72\x95\xa7";
    let noise = b"\x24\x5d\xd0\x34\x08\x64\x75\x01\x14\xc1\x7c\x80\x14\x4e\xba\x8a\x3d\x1e\xfa\xd6\x56\x9f\x72\x24\x9a\x12\x84\x59\xf5\x87";
    let steps = vec![
        observe(
            vec![item(0, b"\xc3(\0", None), item(0, b"10.0.0.1", None)],
            None,
        ),
        observe(
            vec![
                item(0, b"2001:db8::1", None),
                item(1, b"   ", None),
                item(1, b"\xff\xfe", None),
            ],
            None,
        ),
        observe(
            vec![
                item(1, b"\xc3(\0", None),
                item(0, b"198.51.100.0/24", None),
                item(0, b"../../etc/passwd", None),
            ],
            None,
        ),
        observe(
            vec![
                item(2, b"\xff\xfe", None),
                item(3, b"   ", None),
                item(0, b"   ", None),
                item(1, b"10.0.0.1", None),
            ],
            Some((vec![Vec::new(); 3], Vec::new())),
        ),
        observe(
            vec![
                item(0, b"a", Some(-1.0)),
                item(9, b"B", Some(0.012_572_433_590_880_141)),
                item(16, address, Some(f64::INFINITY)),
            ],
            Some((
                [
                    &b"10.0.0.1"[..],
                    b"198.51.100.0/24",
                    b"2001:db8::1",
                    b"Ba\x80",
                    b"   ",
                    noise,
                    b"10.0.0.1",
                    b"10.0.0.1",
                    b"\xc3(\0",
                    b"",
                ]
                .iter()
                .map(|v| v.to_vec())
                .collect(),
                vec![26_402],
            )),
        ),
    ];
    let mut c = engine_with(small_caps());
    for st in steps {
        run(&mut c, st);
        check_invariants(&c);
        assert!(
            c.evidence_count(&s(10)) <= 16,
            "{}",
            c.evidence_count(&s(10))
        );
    }
    assert_eq!(c.evidence_count(&s(10)), 16);
    assert_eq!(c.stats().counters.evidence_evicted, 1);
    assert_eq!(c.stats().counters.evidence_refused, 0);
}

#[test]
fn work_per_observation_is_bounded() {
    // The worst observation the limits allow, against a populated engine, stays fast.
    let mut c = engine();
    for i in 0..300 {
        ingest(
            &mut c,
            fp_pair(obs(&format!("p{i}"), i), "pop")
                .with(EvidenceKind::PayloadHash, format!("h{}", i % 7)),
        );
    }
    let mut o = obs("worst", 1_000);
    for i in 0..256 {
        o = o.with(KINDS[i % 13], format!("h{}", i % 7));
    }
    let start = std::time::Instant::now();
    let r = ingest(&mut c, o);
    assert!(r.candidates <= 4_096);
    assert!(start.elapsed() < Duration::from_secs(20));
}
