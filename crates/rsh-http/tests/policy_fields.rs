//! Limits on leading empty lines, the header timeout before and after the request line, the
//! minimum rate between reads, interim edits and counted request-line grammar.

mod common;

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::task::{Context, Poll};
use std::time::Duration;

use common::{TestHandler, TokioEnv, ok, read_to_close, start, text};
use rsh_base::ConnInfo;
use rsh_http::{
    After, Anomaly, BodyAction, ByteClass, ByteSet, ConnPolicy, EndReason, HeaderEdit,
    HeaderTimerStart, HttpEvent, Interim, LingerOnClose, MinRate, OnLimit, OnTimeout, Parsed,
    Payload, Phase, Repeat, RequestLinePart, RequestLineRules, ResponsePlan, Segment, TimeoutRule,
    parse_request, serve_connection,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::Instant;

fn plan(bytes: &str) -> ResponsePlan {
    ResponsePlan::raw(bytes.to_owned()).then(After::Close)
}

#[tokio::test(start_paused = true)]
async fn leading_empty_lines_are_limited_only_when_asked() {
    let request =
        |lines: usize| format!("{}GET / HTTP/1.1\r\nHost: a\r\n\r\n", "\r\n".repeat(lines));

    // Without a limit, any number is skipped.
    let h = TestHandler::new(|_| ok("fine").then(After::Close));
    let (mut c, task) = start(ConnPolicy::default(), h.clone());
    c.write_all(request(200).as_bytes()).await.unwrap();
    assert!(text(&read_to_close(&mut c).await).starts_with("HTTP/1.1 200"));
    task.await.unwrap();

    let mut policy = ConnPolicy::default();
    policy.limits.max_leading_empty_lines = Some(2);
    policy.on_limit.leading_empty_lines = OnLimit::Plan {
        plan: plan("HTTP/1.1 400 Bad Request\r\n\r\n"),
    };
    for (lines, status) in [(0, "200"), (2, "200"), (3, "400"), (200, "400")] {
        let h = TestHandler::new(|_| ok("fine").then(After::Close));
        let (mut c, task) = start(policy.clone(), h.clone());
        c.write_all(request(lines).as_bytes()).await.unwrap();
        let got = text(&read_to_close(&mut c).await);
        assert!(
            got.starts_with(&format!("HTTP/1.1 {status}")),
            "{lines}: {got}"
        );
        task.await.unwrap();
    }
    // Refused as soon as the line too many arrives, bare LF included.
    let h = TestHandler::new(|_| ok("fine"));
    let (mut c, task) = start(policy.clone(), h.clone());
    c.write_all(b"\n\n\n").await.unwrap();
    assert!(text(&read_to_close(&mut c).await).starts_with("HTTP/1.1 400"));
    task.await.unwrap();
    assert!(matches!(
        parse_request(b"\r\n\r\n\r\n", &policy),
        Parsed::Unparseable(u) if u.anomalies.contains(&Anomaly::TooManyLeadingEmptyLines { limit: 2 })
    ));
}

#[tokio::test(start_paused = true)]
async fn the_header_timeout_answers_only_once_the_request_line_is_complete() {
    let mut policy = ConnPolicy::default();
    policy.timeouts.header = Some(TimeoutRule {
        after_ms: 20_000,
        on_fire: OnTimeout::Plan {
            plan: plan("HTTP/1.1 408 Request Time-out\r\n\r\n"),
        },
    });
    policy.timeouts.header_before_request_line = Some(OnTimeout::Close);
    for (sent, answered) in [
        (&b"GET / HT"[..], false),
        (b"\r\n\r\nGET / HTTP/1.1\r", false),
        (b"GET / HTTP/1.1\r\n", true),
        (b"\r\nGET / HTTP/1.1\r\nHost: a\r\n", true),
    ] {
        let h = TestHandler::new(|_| ok("never"));
        let (mut c, task) = start(policy.clone(), h.clone());
        c.write_all(sent).await.unwrap();
        let began = Instant::now();
        let got = text(&read_to_close(&mut c).await);
        assert_eq!(began.elapsed().as_secs(), 20);
        assert_eq!(
            got.starts_with("HTTP/1.1 408"),
            answered,
            "{:?}: {got:?}",
            text(sent)
        );
        assert_eq!(got.is_empty(), !answered);
        task.await.unwrap();
    }

    // The same when the timer runs before the first byte.
    policy.timeouts.header_start = HeaderTimerStart::Accept;
    let h = TestHandler::new(|_| ok("never"));
    let (mut c, task) = start(policy, h);
    assert!(read_to_close(&mut c).await.is_empty());
    task.await.unwrap();
}

/// A client whose next byte is always ready: the timer behind the read is never reached.
struct Trickle {
    bytes: std::iter::Chain<std::slice::Iter<'static, u8>, std::iter::Repeat<&'static u8>>,
    served: Arc<AtomicUsize>,
}

impl AsyncRead for Trickle {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        std::thread::sleep(Duration::from_millis(2));
        if let Some(b) = self.bytes.next() {
            buf.put_slice(std::slice::from_ref(b));
            self.served.fetch_add(1, Relaxed);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Trickle {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(b.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Serves a [`Trickle`] sending `prefix` and then `a` for ever; returns how the connection
/// ended, how many bytes the client got to send and what the handler saw.
async fn trickled(policy: ConnPolicy, prefix: &'static [u8]) -> (EndReason, usize, Vec<HttpEvent>) {
    let served = Arc::new(AtomicUsize::new(0));
    let io = Trickle {
        bytes: prefix.iter().chain(std::iter::repeat(&b'a')),
        served: served.clone(),
    };
    let h = TestHandler::with_before_body(
        |_| ok("done").then(After::Close),
        |_, _, _| BodyAction::Read { interim: vec![] },
    );
    let summary = serve_connection(
        io,
        ConnInfo::for_test(),
        Arc::new(policy),
        h.clone(),
        TokioEnv::shared(),
    )
    .await
    .unwrap();
    (summary.end, served.load(Relaxed), h.events())
}

/// Real time, not the paused clock: the reads never give the runtime a chance to advance it.
#[tokio::test]
async fn deadlines_are_checked_between_reads_that_are_always_ready() {
    const HEAD: &[u8] = b"GET / HTTP/1.1\r\nX: ";
    let head = |bytes_per_sec, max_ms| {
        let mut p = ConnPolicy::default();
        p.limits.max_head = 200;
        p.timeouts.header = Some(TimeoutRule::close_after(40));
        p.timeouts.header_min_rate = Some(MinRate::new(bytes_per_sec, max_ms));
        p
    };
    let timeout = EndReason::Timeout { phase: Phase::Head };
    // One byte in 2 ms or more is slower than 1000 bytes a second: cut off long before
    // the head limit.
    let (end, sent, _) = trickled(head(1_000, None), HEAD).await;
    assert_eq!(end, timeout, "after {sent} bytes");
    assert!(sent < 200, "{sent}");
    // It is faster than 100 bytes a second, so only the head limit ends it...
    let (end, sent, _) = trickled(head(100, None), HEAD).await;
    assert_ne!(end, timeout, "after {sent} bytes");
    assert!(sent >= 200, "{sent}");
    // ...unless the longest duration does.
    let (end, sent, _) = trickled(head(100, Some(60)), HEAD).await;
    assert_eq!(end, timeout, "after {sent} bytes");
    assert!(sent < 100, "{sent}");

    // The body.
    let mut p = ConnPolicy::default();
    p.timeouts.body = Some(TimeoutRule::close_after(40));
    let (end, sent, _) = trickled(
        p,
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 100000\r\n\r\n",
    )
    .await;
    assert_eq!(end, EndReason::Timeout { phase: Phase::Body }, "{sent}");
    assert!(sent < 200, "{sent}");

    // A lingering close; `max_bytes` only keeps a failing run from never ending.
    let mut p = ConnPolicy::default();
    p.linger.on_close = LingerOnClose::Always;
    p.linger.close_linger_ms = 40;
    p.linger.max_bytes = Some(5_000);
    let (_, sent, events) = trickled(p, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").await;
    let discarded = events
        .iter()
        .find_map(|e| match e {
            HttpEvent::LingerDiscarded { bytes } => Some(*bytes),
            _ => None,
        })
        .unwrap();
    assert!(discarded < 200, "{discarded} discarded of {sent}");
}

#[tokio::test(start_paused = true)]
async fn interim_responses_take_the_last_exchange_edits_when_asked() {
    for edit_interim in [false, true] {
        let mut policy = ConnPolicy {
            max_requests: Some(1),
            edit_interim_responses: edit_interim,
            ..ConnPolicy::default()
        };
        policy.last_request.edits = vec![HeaderEdit::Set {
            name: "Connection".into(),
            value: "close".into(),
        }];
        let interim = || Interim {
            delay_ms: 0,
            payload: Payload::Raw {
                segments: vec![Segment::new("HTTP/1.1 100 Continue\r\n\r\n")],
            },
        };
        let h = TestHandler::with_before_body(
            move |_| {
                let mut p = ok("done");
                p.interim = vec![interim()];
                p
            },
            move |_, _, _| BodyAction::Read {
                interim: vec![interim()],
            },
        );
        let (mut c, task) = start(policy, h);
        c.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\n")
            .await
            .unwrap();
        c.write_all(b"hi").await.unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        task.await.unwrap();
        let got = text(&got);
        let edited = "HTTP/1.1 100 Continue\r\nConnection: close\r\n\r\n";
        let plain = "HTTP/1.1 100 Continue\r\n\r\n";
        let (want, other) = if edit_interim {
            (edited, plain)
        } else {
            (plain, edited)
        };
        assert_eq!(got.matches(want).count(), 2, "{got:?}");
        assert!(!got.contains(other), "{got:?}");
        assert!(got.contains("200 OK\r\nContent-Length: 4\r\nConnection: close"));
    }
}

fn rejected(rules: &RequestLineRules, line: &str) -> Option<(usize, RequestLinePart)> {
    let mut policy = ConnPolicy::default();
    policy.non_http.request_line_rules = Some(rules.clone());
    match parse_request(format!("{line}\r\n\r\n").as_bytes(), &policy) {
        Parsed::Unparseable(u) => u.anomalies.iter().find_map(|a| match a {
            Anomaly::RequestLineRejected { offset, part, .. } => Some((*offset, *part)),
            _ => None,
        }),
        _ => None,
    }
}

#[test]
fn counted_repetitions_in_the_request_line() {
    let one = |set: ByteSet| Repeat {
        set,
        min: 1,
        max: Some(1),
        max_value: None,
    };
    let digits = |max| Repeat {
        set: ByteSet::classes(&[ByteClass::Digit]),
        min: 1,
        max,
        max_value: None,
    };
    let rules = RequestLineRules {
        version_prefix: "HTTP/".into(),
        version_pattern: Some(vec![
            digits(Some(1)),
            one(ByteSet::of(".")),
            digits(Some(3)),
        ]),
        max_target: Some(4),
        max_separators: Some(2),
        ..RequestLineRules::default()
    };
    use RequestLinePart::{Separator, Target, Version};
    for ok in [
        "GET /abc HTTP/1.1",
        "GET  / HTTP/1.999",
        "GET /",
        "GET / HTTP/1.1 ",
    ] {
        assert_eq!(rejected(&rules, ok), None, "{ok:?}");
    }
    for (line, offset, part) in [
        // A second major digit, a missing dot, a fourth minor digit.
        ("GET / HTTP/11.1", 12, Version),
        ("GET / HTTP/1-1", 12, Version),
        ("GET / HTTP/1.1111", 16, Version),
        // Too short: rejected where the token ends.
        ("GET / HTTP/1.", 13, Version),
        ("GET / HTTP/1 x", 12, Version),
        ("GET / HTTP/", 11, Version),
        ("GET /abcd HTTP/1.1", 8, Target),
        ("GET   / HTTP/1.1", 5, Separator),
    ] {
        assert_eq!(rejected(&rules, line), Some((offset, part)), "{line:?}");
    }
}

/// Sends one request over and over, always ready. It ends after 5 s so that a failing run does.
struct Pipeline {
    at: usize,
    began: std::time::Instant,
    /// Takes one byte per write, a tenth of a millisecond each, for those 5 s.
    slow_writes: bool,
}

impl AsyncRead for Pipeline {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        if self.began.elapsed() < Duration::from_secs(5) {
            // As much as fits: many whole requests per read.
            while buf.remaining() > 0 {
                let part = REQUEST.get(self.at..).unwrap_or_default();
                let n = part.len().min(buf.remaining());
                buf.put_slice(&part[..n]);
                self.at = (self.at + n) % REQUEST.len();
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Pipeline {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.slow_writes && self.began.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_micros(100));
            return Poll::Ready(Ok(1));
        }
        Poll::Ready(Ok(b.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn requests_without_a_pause_do_not_outlive_the_connection_limit() {
    for slow_writes in [false, true] {
        let mut policy = ConnPolicy::default();
        policy.timeouts.max_connection_ms = 50;
        let io = Pipeline {
            at: 0,
            began: std::time::Instant::now(),
            slow_writes,
        };
        // Written to its end, the longer one takes at least 5 s.
        let body = if slow_writes { 50_000 } else { 100 };
        let began = std::time::Instant::now();
        let summary = serve_connection(
            io,
            ConnInfo::for_test(),
            Arc::new(policy),
            TestHandler::new(move |_| ResponsePlan::raw(vec![b'x'; body])),
            TokioEnv::shared(),
        )
        .await
        .unwrap();
        assert_eq!(summary.end, EndReason::MaxDuration);
        assert!(began.elapsed() < Duration::from_secs(4));
    }
}

/// nginx's way with a major version above 1: an answer at the digit, whatever the plan says
/// about keeping the connection, and no body read for it.
#[tokio::test(start_paused = true)]
async fn a_request_answered_on_its_version_reads_nothing_more() {
    let mut policy = ConnPolicy::default();
    policy.parse.version.major_decides_above = Some(1);
    policy.parse.version.answer_on_deciding_byte = true;
    let h = TestHandler::new(|_| ResponsePlan::raw("505").then(After::KeepAlive));
    let (mut c, task) = start(policy.clone(), h.clone());
    // A whole head declaring a body, the body, and a second request behind it.
    c.write_all(
        b"POST /x HTTP/3 junk\r\nHost: a\r\nContent-Length: 3\r\n\r\nabcGET / HTTP/1.1\r\n\r\n",
    )
    .await
    .unwrap();
    assert_eq!(text(&read_to_close(&mut c).await), "505");
    assert_eq!(task.await.unwrap().end, EndReason::FramingError);
    let inputs = h.inputs.lock().unwrap();
    assert_eq!(inputs.len(), 1);
    let r = inputs[0].request().unwrap();
    assert_eq!(r.head.method.as_slice(), b"POST");
    assert_eq!(r.head.target.as_slice(), b"/x");
    assert_eq!(r.head.version.as_ref().unwrap().as_slice(), b"HTTP/3");
    assert_eq!(r.head.parsed_version.unwrap().major, 3);
    assert!(r.head.complete);
    assert!(r.head.header("host").is_some());
    assert!(!r.body.complete && r.body.raw.is_empty());
}

/// A version its major number decides ends what the grammar judges, also when the answer
/// waits for the end of the head; what comes before the digit is judged as ever.
#[test]
fn nothing_after_a_deciding_digit_is_judged() {
    let visible = ByteSet::classes(&[ByteClass::Vchar, ByteClass::ObsText]);
    let grammar = |reject_at_line_end| RequestLineRules {
        separator: Some(ByteSet::of(" ")),
        target: Some(visible.clone()),
        version: Some(visible.clone()),
        after_version: Some(ByteSet::default()),
        reject_at_line_end,
        ..RequestLineRules::default()
    };
    for at_line_end in [false, true] {
        let mut policy = ConnPolicy::default();
        policy.parse.version.major_decides_above = Some(1);
        policy.non_http.request_line_rules = Some(grammar(at_line_end));
        let read =
            |line: &str| parse_request(format!("{line}\r\nHost: a\r\n\r\n").as_bytes(), &policy);
        for line in [
            "GET / HTTP/2.0\t",
            "GET / HTTP/3\t",
            "GET / HTTP/3 \x01junk",
            "GET / HTTP/9.9  ",
        ] {
            let Parsed::Request { request, .. } = read(line) else {
                panic!("{line:?} at_line_end={at_line_end}: {:?}", read(line));
            };
            assert!(
                request.head.parsed_version.is_some_and(|v| v.major > 1),
                "{line:?}"
            );
        }
        // A version that does not decide is judged whole.
        assert!(matches!(read("GET / HTTP/1.1\t"), Parsed::Unparseable(_)));
        // So is a byte before the one that decides: reported at the end of the line when
        // the grammar waits for it.
        assert!(matches!(read("GET /\x01 HTTP/3"), Parsed::Unparseable(_)));
        assert!(matches!(read("GET / HTTP/\x013"), Parsed::Unparseable(_)));
        // The head is still waited for.
        assert_eq!(
            parse_request(b"GET / HTTP/3\t", &policy),
            Parsed::Incomplete
        );
    }
}

/// The minor number may be written and bounded apart from the major one.
#[test]
fn leading_zeros_and_the_bound_of_the_minor_number_are_their_own() {
    let mut policy = ConnPolicy::default();
    policy.parse.version.max_digits = 3;
    policy.parse.version.leading_zeros = false;
    let read = |policy: &ConnPolicy, token: &str| match parse_request(
        format!("GET / {token}\r\n\r\n").as_bytes(),
        policy,
    ) {
        Parsed::Request { request, .. } => request.head.parsed_version.map(|v| (v.major, v.minor)),
        other => panic!("{other:?}"),
    };
    assert_eq!(read(&policy, "HTTP/1.01"), None);
    policy.parse.version.minor_leading_zeros = Some(true);
    assert_eq!(read(&policy, "HTTP/1.01"), Some((1, 1)));
    assert_eq!(read(&policy, "HTTP/01.1"), None);
    // Without a bound of its own the minor number is held to `max_digits` and 255.
    assert_eq!(read(&policy, "HTTP/1.000001"), None);
    assert_eq!(read(&policy, "HTTP/1.999"), None);
    policy.parse.version.minor_max = Some(999);
    assert_eq!(read(&policy, "HTTP/1.000001"), Some((1, 1)));
    assert_eq!(read(&policy, "HTTP/1.999"), Some((1, 255)));
    assert_eq!(read(&policy, "HTTP/1.1000"), None);
    assert_eq!(read(&policy, "HTTP/1.1x"), None);
}

/// A grammar that judges at the end of the line reports the byte it refused, and leaves a
/// line that never ends to the header timer.
#[tokio::test(start_paused = true)]
async fn a_grammar_may_wait_for_the_end_of_the_line() {
    let rules = RequestLineRules {
        separator: Some(ByteSet::of(" ")),
        repeated_separators: false,
        reject_at_line_end: true,
        ..RequestLineRules::default()
    };
    assert_eq!(
        rejected(&rules, "GET  / HTTP/1.1"),
        Some((4, RequestLinePart::Separator))
    );
    let mut policy = ConnPolicy::default();
    policy.non_http.request_line_rules = Some(rules);
    assert_eq!(
        parse_request(b"GET  / HTTP/1.1", &policy),
        Parsed::Incomplete
    );
    // A line too long is refused for its length, not for what it holds.
    policy.limits.max_request_line = 16;
    assert!(matches!(
        parse_request(b"GET  /aaaaaaaaaaaaaaaaaaaaaaa", &policy),
        Parsed::Unparseable(u) if matches!(u.anomalies.first(), Some(Anomaly::RequestLineTooLong { .. }))
    ));
    policy.limits.max_request_line = 8192;
    policy.timeouts.header = Some(TimeoutRule::close_after(1_000));
    let h = TestHandler::new(|_| ok("fine"));
    let (mut c, task) = start(policy, h.clone());
    c.write_all(b"GET  /").await.unwrap();
    assert!(read_to_close(&mut c).await.is_empty());
    assert_eq!(
        task.await.unwrap().end,
        EndReason::Timeout { phase: Phase::Head }
    );
}
