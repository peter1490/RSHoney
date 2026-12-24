//! Replay of the hash field expiry survey of Redis 8.12.2
//! (`tests/fixtures/captured-redis-8.12.2/s17`): `HEXPIRE` and its relatives, `HTTL` and its
//! relatives, `HPERSIST`, `HGETDEL`, `HGETEX`, `HSETEX`, what other writes do to a field's
//! expiry, expired fields leaving, and the order of the compact encoding.
//!
//! Every reply is compared byte for byte. The only normalisation is the milliseconds
//! `HPTTL` reports, which must be within `SLACK_MS` of the reference's. The wall clock stands
//! still but for the survey's pauses: the compact encoding lists fields by expiry time, and
//! those the reference set in one millisecond list newest first.

mod replay;

use replay::*;

/// How far a remaining time may be from the reference's: both ran with pauses between steps.
const SLACK_MS: u64 = 150;

/// Differences that are known and why, as `(transcript position, cause)`.
fn known() -> &'static [(&'static str, &'static str)] {
    &[
        ("s17/hash_fields.json/writes_keep_or_drop[18]", NO_MOVE),
        ("s17/hash_fields.json/writes_keep_or_drop[20]", NO_MOVE),
    ]
}

/// `MOVE` is answered with the miss.
const NO_MOVE: &str = "MOVE is not modelled";

/// The known differences of the second survey.
fn more() -> &'static [(&'static str, &'static str)] {
    &[]
}

/// `got` with every remaining time of `HPTTL` that is close to the reference's written as
/// the reference's.
fn close(command: &[Vec<u8>], want: &str, got: &str) -> String {
    let wanted: Vec<&str> = want.split("\\r\\n").collect();
    let mut parts: Vec<String> = got.split("\\r\\n").map(str::to_owned).collect();
    let hpttl = command
        .first()
        .is_some_and(|c| c.eq_ignore_ascii_case(b"HPTTL"));
    if hpttl && wanted.len() == parts.len() {
        for (part, want) in parts.iter_mut().zip(&wanted) {
            let value = |p: &str| p.strip_prefix(':').and_then(|n| n.parse::<i64>().ok());
            if let (Some(a), Some(b)) = (value(want), value(part))
                && a >= 0
                && b >= 0
                && a.abs_diff(b) <= SLACK_MS
            {
                *part = (*want).to_owned();
            }
        }
    }
    parts.join("\\r\\n")
}

#[tokio::test(flavor = "multi_thread")]
async fn hash_field_expiry() {
    let mut diffs = Diffs::default();
    scenes_stopped(&mut diffs, "s17/hash_fields.json", close).await;
    finish(diffs, known());
}

#[tokio::test(flavor = "multi_thread")]
async fn refusals_conversions_order_and_watches() {
    let mut diffs = Diffs::default();
    scenes_stopped(&mut diffs, "s17/hash_fields_more.json", close).await;
    finish(diffs, more());
}
