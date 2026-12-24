//! Snapshot and restore, corrupted snapshots, and journal recovery.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::{Env, TestEnv};
use rsh_cluster::*;

/// Snapshot content without the time it was taken.
fn content(c: &Clusterer) -> serde_json::Value {
    let mut v: serde_json::Value =
        serde_json::from_slice(&c.snapshot().to_bytes().unwrap()).unwrap();
    v.as_object_mut().unwrap().remove("taken_at");
    v
}

fn op(action: AnalystAction) -> AnalystOp {
    AnalystOp::new("alice", "case 7", action)
}

fn activity(vuln: &str) -> Activity {
    Activity {
        vulns: vec![vuln.into()],
        tools: vec!["kit-9".into()],
        stage: Some(Stage::Trigger),
        ..Activity::default()
    }
}

/// A varied history: every evidence class, an actor merge, a pin, campaigns.
fn history() -> Vec<Command> {
    let mut cmds = Vec::new();
    let mut push = |o: Observation| cmds.push(Command::Ingest { observation: o });
    push(
        obs("a", 0)
            .with(EvidenceKind::HoneytokenIssued, "tok-1")
            .with_ip("192.0.2.1".parse().unwrap()),
    );
    push(
        obs("b", 10)
            .with(EvidenceKind::HoneytokenUsed, "tok-1")
            .with_activity(activity("CVE-2026-1")),
    );
    push(fp_pair(obs("c", 20), "rare").with(EvidenceKind::PayloadHash, "p-1"));
    push(fp_pair(obs("d", 30), "rare").with_activity(activity("CVE-2026-1")));
    push(
        obs("e", 40)
            .with(EvidenceKind::PayloadHash, "p-1")
            .with_behaviour(["ls", "id", "uname -a", "wget x"], vec![200, 300, 250]),
    );
    push(obs("f", 50).with_behaviour(["ls", "id", "uname -a", "wget x"], vec![210, 290, 260]));
    push(obs("g", 60).with(
        EvidenceKind::WebshellSecret,
        Value::bytes(vec![0xff, 0xfe, 0x00]),
    ));
    cmds
}

fn build(env: Arc<TestEnv>) -> Clusterer {
    let mut c = Clusterer::new(ClusterConfig::default(), env.clone() as Arc<dyn Env>).unwrap();
    for cmd in history() {
        c.execute(cmd).unwrap();
        env.advance(Duration::from_secs(5));
    }
    let a = actor(&c, "a");
    let c_ = actor(&c, "c");
    c.apply(op(AnalystAction::Merge {
        actors: vec![a, c_],
    }))
    .unwrap();
    c.apply(op(AnalystAction::PinApart {
        a: src("e"),
        b: src("f"),
    }))
    .unwrap();
    c
}

#[test]
fn restore_reproduces_the_state_and_its_future() {
    let env = env();
    let mut live = build(env.clone());
    let bytes = live.snapshot().to_bytes().unwrap();
    let mut restored = Clusterer::restore(
        ClusterConfig::default(),
        env.clone(),
        Snapshot::from_bytes(&bytes).unwrap(),
    )
    .unwrap();
    assert_eq!(restored.snapshot().to_bytes().unwrap(), bytes);
    assert_eq!(restored.partition(), live.partition());
    assert_eq!(restored.stats(), live.stats());
    // The same future on both gives the same events and the same end state.
    let merge_op = live.op_log()[0].id.clone();
    let future = vec![
        Command::Ingest {
            observation: obs("h", 500).with(EvidenceKind::HoneytokenUsed, "tok-1"),
        },
        Command::Undo {
            op: merge_op,
            author: "bob".into(),
            reason: "split again".into(),
            at: at(600),
        },
        Command::Settle { budget: None },
        Command::Tick {
            at: at(30 * 86_400),
        },
        Command::Maintain {
            at: at(40 * 86_400),
        },
    ];
    for cmd in future {
        assert_eq!(
            live.execute(cmd.clone()).unwrap(),
            restored.execute(cmd).unwrap()
        );
    }
    assert_eq!(content(&live), content(&restored));
    check_invariants(&restored);
}

#[test]
fn corrupted_snapshots_are_refused_without_panic() {
    let env = env();
    let c = build(env.clone());
    let bytes = c.snapshot().to_bytes().unwrap();
    let cfg = ClusterConfig::default;
    let restore = |b: &[u8]| {
        Snapshot::from_bytes(b)
            .map_err(|e| e.to_string())
            .and_then(|s| Clusterer::restore(cfg(), env.clone(), s).map_err(|e| e.to_string()))
    };
    for cut in [0, 1, bytes.len() / 3, bytes.len() / 2, bytes.len() - 1] {
        assert!(restore(&bytes[..cut]).is_err(), "truncated at {cut}");
    }
    let mut flipped = bytes.clone();
    for i in (0..flipped.len()).step_by(997) {
        flipped[i] ^= 0x5a;
        let _ = restore(&flipped); // No panic; most flips fail to decode.
    }
    let edit = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        f(&mut v);
        restore(&serde_json::to_vec(&v).unwrap())
    };
    assert!(
        edit(&|v| v["format"] = 99.into())
            .unwrap_err()
            .contains("format")
    );
    // A source pointing at an actor that does not exist.
    let r = edit(&|v| {
        let s = v["state"]["actors"]["of_source"].as_object_mut().unwrap();
        let k = s.keys().next().unwrap().clone();
        s.insert(k, "act_999999".into());
    });
    assert!(r.is_err());
    // A frequency sketch of the wrong shape.
    let r = edit(&|v| {
        let w = &mut v["state"]["index"]["sketch"]["width"];
        *w = (w.as_u64().unwrap() + 1).into();
    });
    assert!(r.is_err());
    // A different sketch configuration cannot read this snapshot's populations.
    let mut other = ClusterConfig::default();
    other.sketch.width = 1 << 10;
    assert!(Clusterer::restore(other, env.clone(), Snapshot::from_bytes(&bytes).unwrap()).is_err());
}

#[test]
fn journal_recovery_rebuilds_the_same_state() {
    let env = env();
    let store = MemoryStore::new();
    let mut c = Clusterer::new(ClusterConfig::default(), env.clone() as Arc<dyn Env>).unwrap();
    let cmds = history();
    let (first, rest) = cmds.split_at(4);
    for cmd in first {
        c.execute_journaled(&store, cmd.clone()).unwrap();
        env.advance(Duration::from_secs(7));
    }
    c.checkpoint(&store).unwrap();
    assert_eq!(store.journal_len(), 0);
    for cmd in rest {
        c.execute_journaled(&store, cmd.clone()).unwrap();
        env.advance(Duration::from_secs(7));
    }
    let a = actor(&c, "a");
    let d = actor(&c, "d");
    let merged = Command::Apply {
        op: op(AnalystAction::Merge { actors: vec![a, d] }),
        at: at(900),
    };
    c.execute_journaled(&store, merged).unwrap();
    // A refused command is journaled, refused again on replay, and changes nothing.
    let refused = Command::Apply {
        op: op(AnalystAction::PinTogether {
            a: src("a"),
            b: src("nobody"),
        }),
        at: at(901),
    };
    assert!(matches!(
        c.execute_journaled(&store, refused),
        Err(JournalError::Command(_))
    ));
    c.execute_journaled(&store, Command::Settle { budget: None })
        .unwrap();
    assert_eq!(store.journal_len(), rest.len() + 3);

    // Recover on another machine, much later: processing times come from the journal.
    let later = Arc::new(TestEnv::new(T0 + 400 * 86_400, 99));
    let r = Clusterer::recover(ClusterConfig::default(), later, &store).unwrap();
    assert_eq!(content(&r), content(&c));
    assert_eq!(r.journal_seq(), c.journal_seq());
    // Without a snapshot, the whole journal is replayed.
    let fresh = MemoryStore::new();
    let mut c2 = Clusterer::new(ClusterConfig::default(), env.clone() as Arc<dyn Env>).unwrap();
    for cmd in history() {
        c2.execute_journaled(&fresh, cmd).unwrap();
    }
    let r2 = Clusterer::recover(ClusterConfig::default(), env.clone(), &fresh).unwrap();
    assert_eq!(content(&r2), content(&c2));
}

#[test]
fn journal_entries_and_events_are_json() {
    let entry = JournalEntry {
        at: at(5),
        command: Command::Ingest {
            observation: obs("j", 5)
                .with(EvidenceKind::PayloadHash, Value::bytes(vec![0xc3, 0x28])),
        },
    };
    let text = serde_json::to_string(&entry).unwrap();
    assert!(text.contains(r#""command":"ingest""#), "{text}");
    assert!(text.contains(r#""hex":"c328""#), "{text}");
    let back: JournalEntry = serde_json::from_str(&text).unwrap();
    assert_eq!(back, entry);
}

/// `tests/fixtures/snapshot-v1.json` was written by the previous version of this crate
/// (default configuration with a 64 by 2 frequency sketch): seven campaigns' worth of
/// invented activity, no seeds, no departed campaigns.
#[test]
fn a_snapshot_of_the_previous_version_is_read() {
    let bytes = include_bytes!("fixtures/snapshot-v1.json");
    let snapshot = Snapshot::from_bytes(bytes).unwrap();
    assert_eq!(snapshot.format, SNAPSHOT_FORMAT);
    let cfg = ClusterConfig {
        sketch: FrequencySketchConfig {
            width: 64,
            depth: 2,
        },
        ..ClusterConfig::default()
    };
    let env = env();
    env.advance(Duration::from_secs(20 * 86_400));
    let mut c = Clusterer::restore(cfg.clone(), env.clone(), snapshot).unwrap();
    check_invariants(&c);
    let s = c.stats();
    assert_eq!(s.campaigns, 3, "{s:?}");
    assert_eq!(s.live_actors, 7, "{s:?}");
    assert!(c.campaigns().iter().all(|v| !v.actors.is_empty()));
    assert_eq!(c.actor_of(&src("f1")), c.actor_of(&src("f2")));
    assert_eq!(c.actor_of(&src("t1")), c.actor_of(&src("t2")));
    // It goes on working, and what it writes now is read again.
    ingest(&mut c, fp_pair(obs("f3", 20 * 86_400), "rare"));
    c.settle(None);
    c.tick();
    assert_eq!(c.actor_of(&src("f3")), c.actor_of(&src("f1")));
    let again = Clusterer::restore(cfg, env, c.snapshot()).unwrap();
    assert_eq!(again.stats(), c.stats());
}
