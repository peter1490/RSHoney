//! Replay of the stream consumer group surveys of Redis 8.12.2
//! (`tests/fixtures/captured-redis-8.12.2/s16`): `XGROUP`, `XINFO`, `XREADGROUP` (with `CLAIM`
//! and blocking), `XACK`, `XPENDING`, `XCLAIM`, `XAUTOCLAIM`, `XSETID`, `XDELEX`, `XACKDEL`,
//! the reference options of `XADD` and `XTRIM`, and the refusals of each.
//!
//! Every reply is compared byte for byte. The only normalisations are wall-clock
//! milliseconds and the short durations `XINFO CONSUMERS`, `XPENDING` and `CLAIM` report,
//! which must be within `SLACK_MS` of the reference's.

mod replay;

use replay::*;

/// How far an idle time may be from the reference's: both ran with pauses between steps.
const SLACK_MS: u64 = 150;

/// Differences that are known and why, as `(transcript position, cause)`.
fn known() -> &'static [(&'static str, &'static str)] {
    &[
        ("s16/streams.json/empty_and_types[10]", STREAM_MEMORY),
        ("s16/streams_more.json/entry_shapes[6]", STREAM_MEMORY),
        ("s16/streams_more.json/nodes[252]", STREAM_MEMORY),
    ]
}

/// The allocations behind a stream (radix trees, groups, pending entries) are modelled from a
/// few measured sizes: these figures are off by 42, 8 and 24 bytes.
const STREAM_MEMORY: &str = "the MEMORY USAGE of this stream is an approximation";

/// The parts of an escaped reply that are durations: the values after `idle` and `inactive`
/// of `XINFO CONSUMERS`, and the idle time of a pending or claimed entry, which is followed by
/// its delivery count.
fn durations(command: &[Vec<u8>], reply: &str) -> Vec<usize> {
    let parts: Vec<&str> = reply.split("\\r\\n").collect();
    let name = command.first().map(|a| a.to_ascii_uppercase());
    let number = |i: usize| {
        parts
            .get(i)
            .and_then(|p| p.strip_prefix(':')?.parse::<i64>().ok())
    };
    (0..parts.len())
        .filter(|&i| match name.as_deref() {
            Some(b"XINFO") => i > 0 && matches!(parts[i - 1], "idle" | "inactive"),
            Some(b"XPENDING" | b"XREADGROUP") => number(i).is_some() && number(i + 1).is_some(),
            _ => false,
        })
        .collect()
}

/// `got` with every duration that is close to the reference's written as the reference's:
/// within `SLACK_MS`, or both counted from the clock (`XCLAIM ... TIME`).
fn close(command: &[Vec<u8>], want: &str, got: &str) -> String {
    let wanted: Vec<&str> = want.split("\\r\\n").collect();
    let mut parts: Vec<String> = got.split("\\r\\n").map(str::to_owned).collect();
    if wanted.len() == parts.len() {
        for i in durations(command, got) {
            let value = |p: &str| p.strip_prefix(':').and_then(|n| n.parse::<i64>().ok());
            if let (Some(a), Some(b)) = (value(wanted[i]), value(&parts[i])) {
                let near = a >= 0 && b >= 0 && a.abs_diff(b) <= SLACK_MS;
                if near || (a > 1_000_000_000 && b > 1_000_000_000) {
                    parts[i] = wanted[i].to_owned();
                }
            }
        }
    }
    parts.join("\\r\\n")
}

async fn survey(file: &str) {
    let mut diffs = Diffs::default();
    scenes(&mut diffs, file, close).await;
    finish(diffs, known());
}

#[tokio::test(flavor = "multi_thread")]
async fn consumer_groups() {
    survey("s16/streams.json").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn claims_times_and_nodes() {
    survey("s16/streams_more.json").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn refusals_and_their_order() {
    survey("s16/streams_refusals.json").await;
}
