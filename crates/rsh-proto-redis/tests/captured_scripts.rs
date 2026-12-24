//! Replay of the script survey of Redis 8.12.2
//! (`tests/fixtures/captured-redis-8.12.2/s22`): scripts that do not compile, what a running
//! script returns and raises, the library calls it makes, the commands it sends, the scripts
//! that lock and rate-limit tools send, `RESP3` replies, and functions.
//!
//! Every reply is compared byte for byte. The one normalisation: `FUNCTION LIST` gives the
//! flags of a function in no order.
//!
//! Replies the engine does not reproduce are listed in `known()` with their cause; the test
//! fails on any other difference and also when a listed one starts to match.

mod replay;

use replay::*;

fn exact(_: &[Vec<u8>], _: &str, got: &str) -> String {
    got.to_owned()
}

fn known() -> &'static [(&'static str, &'static str)] {
    &[(
        "s22/scripts.json/control[0]",
        "the order `pairs` walks a table with several string keys is not reproduced: a miss",
    )]
}

#[tokio::test(flavor = "multi_thread")]
async fn scripts_and_functions() {
    let mut diffs = Diffs::default();
    scenes(&mut diffs, "s22/scripts.json", exact).await;
    finish(diffs, known());
}
