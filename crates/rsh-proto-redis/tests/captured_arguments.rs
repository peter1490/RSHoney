//! Replay of the argument survey of Redis 8.12.2
//! (`tests/fixtures/captured-redis-8.12.2/s21`): values and names `CONFIG SET` refuses,
//! `REPLICAOF` and `REPLCONF`, `CLIENT SETINFO`, `CLIENT LIST` and `CLIENT KILL` filters,
//! and numbers that overflow.
//!
//! Every reply is compared byte for byte, except a `CLIENT LIST` line, whose fields are the
//! connection's.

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
async fn refused_arguments() {
    let mut diffs = Diffs::default();
    scenes(&mut diffs, "s21/arguments.json", exact).await;
    finish(diffs, known());
}
