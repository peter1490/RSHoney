//! The data-rate timers against [`read_verdict`], and `continue_when_body_arrived`. The
//! policies here are made up to exercise the mechanisms; the captured ones are replayed in
//! `captured.rs`.

mod common;

use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_http::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

fn rate() -> impl Strategy<Value = MinRate> {
    (
        1u64..2_000,
        prop::option::of(1u64..90_000),
        prop_oneof![Just(0u64), 1u64..3_000],
        prop::option::of(1u64..90_000),
        any::<bool>(),
    )
        .prop_map(
            |(bytes_per_sec, max_ms, min_wait, max_wait, hold)| MinRate {
                min_read_wait_ms: min_wait,
                max_read_wait_ms: max_wait,
                hold_back_unterminated_line: hold,
                ..MinRate::new(bytes_per_sec, max_ms)
            },
        )
}

/// Gaps between arrivals (ms) and what arrives: header bytes that never end the head.
fn schedule() -> impl Strategy<Value = Vec<(u64, Vec<u8>)>> {
    let piece = prop_oneof![
        "[a-z]{1,200}".prop_map(String::into_bytes),
        "[a-z]{1,20}".prop_map(|s| format!("{s}: v\r\n").into_bytes()),
    ];
    prop::collection::vec((1u64..30_000, piece), 0..12)
}

/// When the engine gives up on the head, from its first byte.
async fn engine_cut(after_ms: u64, rate: MinRate, sends: Vec<(u64, Vec<u8>)>) -> u64 {
    let mut p = ConnPolicy::default();
    p.timeouts.header = Some(TimeoutRule::close_after(after_ms));
    p.timeouts.header_min_rate = Some(rate);
    p.timeouts.max_connection_ms = 10_000_000;
    let h = TestHandler::new(|_| ResponsePlan::default());
    let (client, task) = start(p, h);
    let (mut rd, mut wr) = tokio::io::split(client);
    let t0 = Instant::now();
    let writer = tokio::spawn(async move {
        for (at, bytes) in sends {
            tokio::time::sleep_until(t0 + Duration::from_millis(at)).await;
            let _ = wr.write_all(&bytes).await;
        }
        std::future::pending::<()>().await;
    });
    let mut out = Vec::new();
    rd.read_to_end(&mut out).await.unwrap();
    writer.abort();
    let cut = u64::try_from(t0.elapsed().as_millis()).unwrap();
    let summary = task.await.unwrap();
    assert_eq!(summary.end, EndReason::Timeout { phase: Phase::Head });
    cut
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// The engine cuts a head exactly when `read_verdict` says it will.
    #[test]
    fn the_engine_and_read_verdict_agree(
        after_ms in 1u64..60_000,
        rate in rate(),
        pieces in schedule(),
    ) {
        // The request line first, at time 0, which starts the header timer.
        let mut sends = vec![(0u64, b"GET / HTTP/1.1\r\n".to_vec())];
        let mut at = 0;
        for (gap, bytes) in pieces {
            at += gap;
            sends.push((at, bytes));
        }
        let arrivals: Vec<(Duration, &[u8])> = sends
            .iter()
            .map(|(t, b)| (Duration::from_millis(*t), b.as_slice()))
            .collect();
        let ReadVerdict::TimedOut(want) =
            read_verdict(after_ms, Some(&rate), Phase::Head, &arrivals, None)
        else {
            panic!("a head that never ends cannot complete");
        };
        let want = u64::try_from(want.as_millis()).unwrap();
        // An arrival on the very millisecond a wait ends could be read before or after the
        // timer: such schedules are not decidable.
        let tie = sends.iter().skip(1).any(|(t, _)| t.abs_diff(want) <= 1);
        prop_assume!(!tie);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let got = rt.block_on(engine_cut(after_ms, rate, sends.clone()));
        prop_assert!(got.abs_diff(want) <= 1, "engine {got} ms, verdict {want} ms: {sends:?}");
    }

    /// No arithmetic of the verdict panics, whatever the numbers.
    #[test]
    fn read_verdict_takes_any_numbers(
        after_ms in any::<u64>(),
        bytes_per_sec in any::<u64>(),
        max_ms in any::<Option<u64>>(),
        min_wait in any::<u64>(),
        max_wait in any::<Option<u64>>(),
        arrivals in prop::collection::vec((any::<u64>(), prop::collection::vec(any::<u8>(), 0..32)), 0..8),
        complete in any::<Option<usize>>(),
        head in any::<bool>(),
    ) {
        let rate = MinRate {
            min_read_wait_ms: min_wait,
            max_read_wait_ms: max_wait,
            ..MinRate::new(bytes_per_sec, max_ms)
        };
        let a: Vec<(Duration, &[u8])> = arrivals
            .iter()
            .map(|(t, b)| (Duration::from_millis(*t), b.as_slice()))
            .collect();
        let phase = if head { Phase::Head } else { Phase::Body };
        let _ = read_verdict(after_ms, Some(&rate), phase, &a, complete);
        let _ = read_verdict(after_ms, None, phase, &a, complete);
    }
}

#[test]
fn a_read_wait_of_zero_is_refused() {
    let mut p = ConnPolicy::default();
    p.timeouts.body_min_rate = Some(MinRate {
        max_read_wait_ms: Some(0),
        ..MinRate::new(500, None)
    });
    assert_eq!(
        p.validate(),
        Err(PolicyError::ZeroReadWait("body_min_rate"))
    );
}

/// The bytes written for a POST with `Expect: 100-continue`, the body's bytes sent in the
/// parts of `body` (the first with the head).
async fn expecting(
    when: ContinueWhenBodyArrived,
    framing: &str,
    body: [&str; 2],
    from_handler: bool,
) -> String {
    let mut p = ConnPolicy {
        continue_when_body_arrived: when,
        ..ConnPolicy::default()
    };
    if !from_handler {
        p.interim.expect_continue = vec![continue_interim()];
    }
    let h = TestHandler::with_before_body(
        |_| ok("done").then(After::Close),
        move |_, _, _| BodyAction::Read {
            interim: if from_handler {
                // A handler may also write other interim responses: those stay.
                vec![
                    Interim {
                        delay_ms: 0,
                        payload: Payload::Raw {
                            segments: vec![Segment::new("HTTP/1.1 103 Early Hints\r\n\r\n")],
                        },
                    },
                    continue_interim(),
                ]
            } else {
                Vec::new()
            },
        },
    );
    let (mut c, _task) = start(p, h);
    let head = format!("POST / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\n{framing}\r\n\r\n");
    c.write_all(format!("{head}{}", body[0]).as_bytes())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    c.write_all(body[1].as_bytes()).await.unwrap();
    text(&read_to_close(&mut c).await)
}

fn continue_interim() -> Interim {
    Interim {
        delay_ms: 0,
        payload: Payload::Raw {
            segments: vec![Segment::new("HTTP/1.1 100 Continue\r\n\r\n")],
        },
    }
}

#[tokio::test(start_paused = true)]
async fn continue_is_skipped_as_the_policy_says() {
    use ContinueWhenBodyArrived::{Send, SkipIfAny, SkipIfComplete};
    let length = "Content-Length: 4";
    let chunked = "Transfer-Encoding: chunked";
    // (framing, body with the head, body later, any of it there, all of it there)
    for (framing, first, rest, any, complete) in [
        (length, "abcd", "", true, true),
        (length, "ab", "cd", true, false),
        (length, "", "abcd", false, false),
        (chunked, "4\r\nabcd\r\n0\r\n\r\n", "", true, true),
        (chunked, "4\r\nabcd\r\n", "0\r\n\r\n", true, false),
        (chunked, "", "4\r\nabcd\r\n0\r\n\r\n", false, false),
    ] {
        for (when, skipped) in [(Send, false), (SkipIfAny, any), (SkipIfComplete, complete)] {
            let got = expecting(when, framing, [first, rest], false).await;
            assert_eq!(
                got.starts_with("HTTP/1.1 100 Continue\r\n\r\n"),
                !skipped,
                "{when:?} {framing} {first:?}: {got:?}"
            );
            assert!(got.ends_with("done"), "{got:?}");
        }
    }
    // A handler's own 100 follows the policy too; its other interim responses stay.
    assert_eq!(
        expecting(SkipIfComplete, length, ["abcd", ""], true).await,
        "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone"
    );
    assert!(
        expecting(SkipIfComplete, length, ["", "abcd"], true)
            .await
            .starts_with("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n")
    );
}

#[test]
fn a_major_number_decides_when_the_policy_says_so() {
    let mut p = ConnPolicy::default();
    p.parse.version.major_decides_above = Some(1);
    let read = |policy: &ConnPolicy, token: &str| {
        let line = format!("GET / {token}\r\nHost: x\r\n\r\n");
        match parse_request(line.as_bytes(), policy) {
            Parsed::Request { request, .. } => {
                request.head.parsed_version.map(|v| (v.major, v.minor))
            }
            _ => None,
        }
    };
    for (token, want) in [
        ("HTTP/3", Some((3, 0))),
        ("HTTP/3x", Some((3, 0))),
        ("HTTP/2.0x", Some((2, 0))),
        ("HTTP/300.0", Some((255, 0))),
        ("HTTP/1", None),
        ("HTTP/03", None),
        ("HTTP/.1", None),
        ("HTTP/1.1", Some((1, 1))),
        ("http/3", None),
    ] {
        assert_eq!(read(&p, token), want, "{token}");
    }
    let plain = ConnPolicy::default();
    assert_eq!(read(&plain, "HTTP/3"), None);
    assert_eq!(read(&plain, "HTTP/2.0x"), None);
}
