//! Same seed and specification → byte-identical world, across runs, threads and machines.

mod common;

use rsh_world::freeze::{canonical_bytes, content_hash};
use rsh_world::generate::generate;

fn world_hash(seed: u64, people: u32) -> String {
    let spec = common::spec("determinism", "retail", "fr", people);
    let w = generate(seed, &spec, &common::packs(), &common::catalog())
        .unwrap_or_else(|e| panic!("generate: {e}"));
    content_hash(&w).unwrap_or_else(|e| panic!("hash: {e}"))
}

#[test]
fn same_seed_same_bytes() {
    let spec = common::spec("determinism", "manufacturing", "gb", 120);
    let (packs, catalog) = (common::packs(), common::catalog());
    let a = generate(42, &spec, &packs, &catalog).unwrap_or_else(|e| panic!("{e}"));
    let b = generate(42, &spec, &packs, &catalog).unwrap_or_else(|e| panic!("{e}"));
    let (ba, bb) = (canonical_bytes(&a), canonical_bytes(&b));
    assert!(ba.is_ok());
    assert_eq!(ba, bb);
}

#[test]
fn different_seeds_differ() {
    assert_ne!(world_hash(1, 80), world_hash(2, 80));
}

#[test]
fn identical_across_threads() {
    let expected = world_hash(9, 90);
    let handles: Vec<_> = (0..4)
        .map(|_| std::thread::spawn(|| world_hash(9, 90)))
        .collect();
    for h in handles {
        let got = h.join().unwrap_or_else(|_| panic!("thread panicked"));
        assert_eq!(got, expected);
    }
}

/// Pins the output for one seed and specification. The hash covers every byte of the world,
/// so it changes on any machine, platform or dependency difference that alters generation;
/// when generation changes on purpose, regenerate with `RSH_UPDATE_GOLDEN=1 cargo test`.
#[test]
fn golden_hash() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/golden-world.sha256"
    );
    let got = world_hash(20_261_121, 150);
    if std::env::var_os("RSH_UPDATE_GOLDEN").is_some() {
        std::fs::write(path, format!("{got}\n")).unwrap_or_else(|e| panic!("write golden: {e}"));
        return;
    }
    let expected = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read golden: {e}"));
    assert_eq!(
        got,
        expected.trim(),
        "generation output changed (see the test's doc comment)"
    );
}

#[test]
fn generation_reads_no_clock() {
    // Two generations separated in wall-clock time are identical: only the specification's
    // reference time matters.
    let a = world_hash(5, 40);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert_eq!(a, world_hash(5, 40));
}
