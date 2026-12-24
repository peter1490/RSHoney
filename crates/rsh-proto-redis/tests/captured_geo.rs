//! Replay of the geospatial survey of Redis 8.12.2
//! (`tests/fixtures/captured-redis-8.12.2/s19`): scores, positions, geohashes, distances,
//! search shapes and the order of their results, stores and refusals.
//!
//! Every reply is compared byte for byte.

mod replay;

use replay::*;

/// Differences that are known and why, as `(transcript position, cause)`.
fn known() -> &'static [(&'static str, &'static str)] {
    &[]
}

fn exact(_: &[Vec<u8>], _: &str, got: &str) -> String {
    got.to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn geospatial_commands() {
    let mut diffs = Diffs::default();
    scenes(&mut diffs, "s19/geo.json", exact).await;
    finish(diffs, known());
}
