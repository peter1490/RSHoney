//! Shared helpers for the integration tests.
#![allow(dead_code)]

use rsh_core::Timestamp;
use rsh_world::catalog::Catalog;
use rsh_world::model::HostRole;
use rsh_world::packs::Packs;
use rsh_world::spec::{ProductSpec, WorldSpec};

/// The illustrative (fictional, UNVERIFIED) catalogue.
pub fn catalog() -> Catalog {
    Catalog::from_yaml_str(include_str!("../fixtures/illustrative-catalog.yaml"))
        .unwrap_or_else(|e| panic!("catalogue: {e}"))
}

/// The built-in packs.
pub fn packs() -> Packs {
    Packs::builtin().unwrap_or_else(|e| panic!("packs: {e}"))
}

/// 2026-11-21T09:30:00Z.
pub fn reference() -> Timestamp {
    Timestamp::from_unix_seconds(1_795_253_400).unwrap_or(Timestamp::UNIX_EPOCH)
}

/// 2026-12-28T10:00:00Z, after the captures of the real catalogues.
pub fn reference_after_capture() -> Timestamp {
    Timestamp::from_unix_seconds(1_798_452_000).unwrap_or(Timestamp::UNIX_EPOCH)
}

/// A spec with decoy products.
pub fn spec(id: &str, sector: &str, country: &str, people: u32) -> WorldSpec {
    let mut s = WorldSpec::new(id, sector, country, people, reference());
    s.public_ranges = vec![
        "198.51.100.0/24"
            .parse()
            .unwrap_or_else(|_| panic!("range")),
    ];
    s.products = vec![
        ProductSpec {
            product: "quill-cms".into(),
            role: HostRole::Cms,
            count: 1,
            exposed: true,
            site: None,
        },
        ProductSpec {
            product: "larkspur-linux".into(),
            role: HostRole::Database,
            count: 1,
            exposed: false,
            site: None,
        },
        ProductSpec {
            product: "palisade-fw".into(),
            role: HostRole::VpnGateway,
            count: 1,
            exposed: true,
            site: None,
        },
    ];
    s
}
