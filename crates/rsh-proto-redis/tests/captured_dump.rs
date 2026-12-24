//! Replay of the `DUMP` and `RESTORE` survey of Redis 8.12.2
//! (`tests/fixtures/captured-redis-8.12.2/s18`): the payload of every value type, loading
//! those payloads, the options of `RESTORE`, and payloads that do not load.
//!
//! Every reply is compared byte for byte. The only normalisations are the milliseconds of a
//! time to live that counts down.

mod replay;

use replay::*;

/// Differences that are known and why, as `(transcript position, cause)`.
fn known() -> &'static [(&'static str, &'static str)] {
    &[
        ("s18/dump.json/large_encodings[4]", TABLE_ORDER),
        ("s18/dump.json/large_encodings[9]", TABLE_ORDER),
        (
            "s18/dump.json/restored[41]",
            "an encoding follows what a key holds now: a short quicklist reads as a listpack",
        ),
        (
            "s18/dump.json/payloads[77]",
            "a member twice in an intset is held once",
        ),
    ]
}

/// A hash table is written in the reference's table order, the engine's in insertion order.
const TABLE_ORDER: &str = "the order of a hash table is not reproduced";

/// `got` with a time to live close to the reference's written as the reference's.
fn close(command: &[Vec<u8>], want: &str, got: &str) -> String {
    let pttl = command
        .first()
        .is_some_and(|c| c.eq_ignore_ascii_case(b"PTTL"));
    let value = |p: &str| {
        p.trim_end_matches("\\r\\n")
            .strip_prefix(':')?
            .parse::<i64>()
            .ok()
    };
    match (value(want), value(got)) {
        (Some(a), Some(b)) if pttl && a >= 0 && b >= 0 && a.abs_diff(b) <= 150 => want.to_owned(),
        _ => got.to_owned(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dump_and_restore() {
    let mut diffs = Diffs::default();
    scenes(&mut diffs, "s18/dump.json", close).await;
    finish(diffs, known());
}
