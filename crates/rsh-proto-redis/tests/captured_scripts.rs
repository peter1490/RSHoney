//! Replay of the script survey of Redis 8.12.2
//! (`tests/fixtures/captured-redis-8.12.2/s22`): scripts that do not compile, what a running
//! script returns and raises, the library calls it makes, the commands it sends, the scripts
//! that lock and rate-limit tools send, `RESP3` replies, and functions.
//!
//! Every reply is compared byte for byte, without normalisation. Replies of the script survey
//! the engine does not reproduce are listed in `known()` with their cause; the test fails on
//! any other difference and also when a listed one starts to match. The S27 survey lists its own.

mod replay;

use replay::*;

fn exact(_: &[Vec<u8>], _: &str, got: &str) -> String {
    got.to_owned()
}

fn known() -> &'static [(&'static str, &'static str)] {
    &[]
}

#[tokio::test(flavor = "multi_thread")]
async fn scripts_and_functions() {
    let mut diffs = Diffs::default();
    scenes(&mut diffs, "s22/scripts.json", exact).await;
    finish(diffs, known());
}

/// The S27 survey: what a script's libraries answer, help texts, argument refusals, stream
/// trimming and deletion rules, field order of a hash with expiry, `CONFIG SET` checks, number
/// texts, function payloads and the memory of trees and of expiring fields.
#[tokio::test(flavor = "multi_thread")]
async fn libraries_and_refusals() {
    let mut diffs = Diffs::default();
    scenes(&mut diffs, "s27/other.json", exact).await;
    finish(
        diffs,
        &[(
            "s27/other.json/list_nodes[14]",
            "one command pushed past the node size, so the reference's first node keeps the \
             margin of a later one; the decoy does not know how a list was built",
        )],
    );
}
