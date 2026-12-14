//! The illustrative YAML descriptors deserialise, build, mint and round-trip.

mod common;

use common::*;
use rsh_honeytoken::{Discriminator, KindSpec, Minter, MinterConfig, PlacementId};

#[test]
fn illustrative_descriptors_round_trip() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/illustrative-kinds.yaml"
    ))
    .unwrap();
    assert!(text.starts_with("# UNVERIFIED — not captured from a reference system"));
    let specs: Vec<KindSpec> = serde_yaml_ng::from_str(&text).unwrap();
    assert_eq!(specs.len(), 8);
    let env = env(71);
    let m = Minter::from_specs(keyring(env.as_ref()), &specs, MinterConfig::default()).unwrap();
    let scanner = m.scanner(env.clone());
    for (i, spec) in specs.iter().enumerate() {
        let p = m
            .new_placement(PlacementId(i as u32 + 1), env.as_ref())
            .unwrap();
        let t = m
            .mint(spec.id(), &p, &Discriminator::None, env.as_ref())
            .unwrap();
        let trips = scanner
            .scan(format!("config: {}\n", t.value).as_bytes())
            .trips;
        assert!(
            trips
                .iter()
                .any(|tr| tr.kind == t.kind && tr.placement == t.placement),
            "{}: {trips:?}",
            t.kind
        );
        // Descriptors serialise back to an equivalent form.
        let yaml = serde_yaml_ng::to_string(spec).unwrap();
        let back: KindSpec = serde_yaml_ng::from_str(&yaml).unwrap();
        assert_eq!(&back, spec);
    }
}
