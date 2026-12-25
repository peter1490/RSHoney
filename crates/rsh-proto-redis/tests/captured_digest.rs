//! Replay of the digest survey of Redis 8.12.2
//! (`tests/fixtures/captured-redis-8.12.2/s20`): `DIGEST` of strings of every length class,
//! and `IFDEQ`/`IFDNE` of `SET` and `DELEX`.
//!
//! Every reply is compared byte for byte.

mod replay;

use replay::*;

fn exact(_: &[Vec<u8>], _: &str, got: &str) -> String {
    got.to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn digests_and_their_conditions() {
    let mut diffs = Diffs::default();
    scenes(&mut diffs, "s20/digest.json", exact).await;
    finish(diffs, &[]);
}
