//! Replay of the usage survey of Redis 8.12.2 (`tests/fixtures/captured-redis-8.12.2/s23`):
//! the slow log, `MEMORY USAGE` of hash tables, lists of several nodes, streams and strings
//! changed in place, and `OBJECT FREQ` under an LFU policy.
//!
//! Every reply is compared byte for byte, with these normalisations: in a slow log entry the
//! number, the time, the duration and the client's address are the reference's.
//!
//! Replies the engine does not reproduce are listed in `known()` with their cause; the test
//! fails on any other difference and also when a listed one starts to match.

mod replay;

use replay::*;

/// Gives the engine's slow log entries the reference's numbers, times, durations and
/// addresses, which are the run's own.
fn slow_log(args: &[Vec<u8>], want: &str, got: &str) -> String {
    let is = |i: usize, w: &str| {
        args.get(i)
            .is_some_and(|a| a.eq_ignore_ascii_case(w.as_bytes()))
    };
    if is(0, "HELLO") {
        // The connection's number is the run's own.
        let id = |t: &str| {
            let at = t.find("$2\\r\\nid\\r\\n")? + "$2\\r\\nid\\r\\n".len();
            let len = t[at..].find("\\r\\n")?;
            Some((at, at + len))
        };
        return match (id(want), id(got)) {
            (Some((a, b)), Some((c, d))) => format!("{}{}{}", &got[..c], &want[a..b], &got[d..]),
            _ => got.to_owned(),
        };
    }
    if !(is(0, "SLOWLOG") && is(1, "GET")) {
        return got.to_owned();
    }
    let reference: Vec<&str> = want.split("\\r\\n").collect();
    let mut tokens: Vec<String> = got.split("\\r\\n").map(str::to_owned).collect();
    if reference.len() != tokens.len() {
        return got.to_owned();
    }
    let mut numbers = 0;
    for i in 0..tokens.len() {
        if tokens[i] == "*8" {
            numbers = 3;
        } else if numbers > 0 && tokens[i].starts_with(':') && reference[i].starts_with(':') {
            tokens[i] = reference[i].to_owned();
            numbers -= 1;
        }
        let address = |t: &str| t.contains('.') && t.rsplit_once(':').is_some();
        if i > 0 && address(&tokens[i]) && address(reference[i]) && tokens[i - 1].starts_with('$') {
            tokens[i] = reference[i].to_owned();
            tokens[i - 1] = reference[i - 1].to_owned();
        }
    }
    tokens.join("\\r\\n")
}

fn known() -> &'static [(&'static str, &'static str)] {
    const AT_ONCE: &str = "the reference keeps one listpack when one command brings more \
                           elements than a node holds by a little; the engine decides from \
                           the list as it is";
    &[
        ("s23/usage.json/lists[27]", AT_ONCE),
        ("s23/usage.json/lists[28]", AT_ONCE),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_log_usage_and_frequency() {
    let mut diffs = Diffs::default();
    scenes(&mut diffs, "s23/usage.json", slow_log).await;
    finish(diffs, known());
}
