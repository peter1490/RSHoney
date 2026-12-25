//! Property tests: arbitrary bytes never panic, the parser is lossless, memory stays bounded
//! and every connection terminates.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_http::*;
use tokio::io::AsyncWriteExt;

fn concat(head: &RequestHead) -> Vec<u8> {
    let mut v = head.leading.to_vec();
    v.extend_from_slice(&head.request_line);
    for h in &head.headers {
        v.extend_from_slice(&h.raw);
    }
    v.extend_from_slice(&head.terminator);
    v
}

fn small_policy() -> ConnPolicy {
    let mut p = ConnPolicy::default();
    p.limits.max_request_line = 128;
    p.limits.max_header_line = 128;
    p.limits.max_headers = 16;
    p.limits.max_head = 512;
    p.limits.max_body = 256;
    p.limits.max_body_wire = 512;
    p.limits.max_chunk_line = 32;
    p.limits.max_trailers = 64;
    p.limits.max_anomalies = 16;
    p.limits.read_chunk = 64;
    p
}

/// What a parse says about the head, leaving out how much input there was.
fn verdict(parsed: &Parsed) -> Option<(Option<UnparseableCause>, Vec<u8>, Option<Anomaly>)> {
    match parsed {
        Parsed::Incomplete => None,
        Parsed::Request { request, .. } => Some((None, request.head.raw.to_vec(), None)),
        Parsed::Unparseable(u) => Some((Some(u.cause), Vec::new(), u.anomalies.first().cloned())),
    }
}

/// Request heads that break limits and grammars often.
fn headish() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        4 => prop::sample::select(vec![
            "GET", "get", " ", " ", "/", "a", "bbbbbbbbbbbb", "HTTP/1.1", ":", ":", "\r\n",
            "\r\n", "\n", "\r", "\t", "X-y", "",
        ])
        .prop_map(|s| s.as_bytes().to_vec()),
        1 => prop::collection::vec(any::<u8>(), 1..3),
    ];
    let start = prop::sample::select(vec!["GET / HTTP/1.1\r\n", "GET ", "G", "\r\n", "\n\r\nG"]);
    (start, prop::collection::vec(piece, 0..60)).prop_map(|(start, pieces)| {
        let mut v = start.as_bytes().to_vec();
        v.extend(pieces.into_iter().flatten());
        v
    })
}

fn grammar_policy() -> impl Strategy<Value = ConnPolicy> {
    let before = (
        prop::sample::select(vec![65_536usize, 24, 40, 80, 160]),
        prop::option::of(0usize..4),
        any::<[bool; 2]>(),
    );
    let limits = (
        8usize..64,
        4usize..32,
        1usize..6,
        any::<bool>(),
        prop::sample::select(vec![
            LineCutoff::LineEnd,
            LineCutoff::Exceeded,
            LineCutoff::Certain,
        ]),
    );
    let flags = any::<[bool; 8]>();
    let sets = (any::<bool>(), any::<bool>(), prop::option::of(1usize..8));
    (before, limits, flags, sets).prop_map(|(before, limits, f, sets)| {
        let (line, header, headers, term, cutoff) = limits;
        let mut p = ConnPolicy::default();
        p.limits.max_head = before.0;
        p.limits.max_leading_empty_lines = before.1;
        p.non_http.cutoff_on_invalid_method_byte = before.2[0];
        p.limits.max_request_line = line;
        p.limits.max_header_line = header;
        p.limits.max_headers = headers;
        p.limits.count_terminator = term;
        p.limits.line_cutoff = cutoff;
        let letters = ByteSet::classes(&[ByteClass::Alpha]);
        p.non_http.request_line_rules = f[0].then(|| RequestLineRules {
            method: Some(ByteSet::classes(&[ByteClass::Upper])),
            cr_requires_lf: f[1],
            bare_lf: f[2],
            leading_empty_lines: before.2[1],
            reject_at_line_end: f[7],
            ..RequestLineRules::default()
        });
        p.non_http.header_line_rules = Some(HeaderLineRules {
            name: sets.0.then(|| letters.clone()),
            value: sets
                .1
                .then(|| ByteSet::classes(&[ByteClass::Vchar, ByteClass::Whitespace])),
            max_name: sets.2,
            empty_name: f[3],
            space_before_colon: f[4],
            missing_colon: f[5],
            obs_fold: f[6],
            bare_lf: f[2],
            cr_requires_lf: f[1],
            ..HeaderLineRules::default()
        });
        p
    })
}

fn check_parsed(input: &[u8], policy: &ConnPolicy) {
    match parse_request(input, policy) {
        Parsed::Request { request, consumed } => {
            assert!(consumed <= input.len());
            assert_eq!(concat(&request.head), request.head.raw.as_slice());
            let mut whole = request.head.raw.to_vec();
            whole.extend_from_slice(&request.body.raw);
            assert_eq!(whole.as_slice(), &input[..consumed]);
            assert!(request.anomalies.len() <= policy.limits.max_anomalies + 1);
            assert!(request.head.raw.len() <= policy.limits.max_head);
            assert!(request.body.data.len() as u64 <= policy.limits.max_body);
        }
        Parsed::Unparseable(u) => {
            assert_eq!(u.raw.as_slice(), input);
            assert!(u.anomalies.len() <= policy.limits.max_anomalies + 1);
        }
        Parsed::Incomplete => {}
    }
}

/// Request-shaped bytes: real tokens, odd separators and terminators, random framing.
fn requestish() -> impl Strategy<Value = Vec<u8>> {
    let method = prop::sample::select(vec![
        &b"GET"[..],
        b"POST",
        b"PUT",
        b"CONNECT",
        b"OPTIONS",
        b"PRI",
        b"get",
        b"G\0T",
        b"",
    ]);
    let target = prop::sample::select(vec![
        &b"/"[..],
        b"/a?b=c",
        b"*",
        b"http://h/x",
        b"h:443",
        b"/a b",
        b"",
        b"/\x01",
    ]);
    let version = prop::sample::select(vec![
        &b"HTTP/1.1"[..],
        b"HTTP/1.0",
        b"HTTP/2.0",
        b"http/1.1",
        b"HTTP/1.10",
        b"",
    ]);
    let sep = prop::sample::select(vec![&b" "[..], b"  ", b"\t", b""]);
    let eol = prop::sample::select(vec![&b"\r\n"[..], b"\n", b"\r", b""]);
    let header = (
        prop::sample::select(vec![
            &b"Host"[..],
            b"Content-Length",
            b"Transfer-Encoding",
            b"Expect",
            b"X",
            b"",
            b"Host ",
            b" folded",
        ]),
        prop::sample::select(vec![&b": "[..], b":", b" : ", b""]),
        prop::sample::select(vec![
            &b"a"[..],
            b"5",
            b"0",
            b"chunked",
            b"Chunked",
            b"5, 6",
            b"-1",
            b"100-continue",
            b"gzip, chunked",
            b"\x00",
        ]),
        eol.clone(),
    );
    (
        method,
        sep.clone(),
        target,
        sep,
        version,
        eol.clone(),
        prop::collection::vec(header, 0..6),
        eol,
        prop::collection::vec(any::<u8>(), 0..40),
    )
        .prop_map(|(m, s1, t, s2, v, e1, headers, e2, tail)| {
            let mut out = Vec::new();
            out.extend_from_slice(m);
            out.extend_from_slice(s1);
            out.extend_from_slice(t);
            out.extend_from_slice(s2);
            out.extend_from_slice(v);
            out.extend_from_slice(e1);
            for (n, c, val, e) in headers {
                out.extend_from_slice(n);
                out.extend_from_slice(c);
                out.extend_from_slice(val);
                out.extend_from_slice(e);
            }
            out.extend_from_slice(e2);
            out.extend_from_slice(&tail);
            out
        })
}

/// Cases the property below is unlikely to meet: which rule is broken first must not depend on
/// how the bytes arrive.
#[test]
fn the_first_broken_rule_wins_however_the_bytes_arrive() {
    let mut p = ConnPolicy::default();
    p.non_http.cutoff_on_invalid_method_byte = true;
    p.non_http.request_line_rules = Some(RequestLineRules {
        cr_requires_lf: true,
        ..RequestLineRules::default()
    });
    p.limits.max_request_line = 10;
    p.limits.max_header_line = 12;
    p.limits.max_head = 40;
    p.limits.count_terminator = false;
    p.limits.line_cutoff = LineCutoff::Exceeded;
    for (input, first) in [
        // A CR where the limit is reached, and what follows it.
        (&b"GET /aaaaa\rbcd"[..], "request_line_rejected"),
        (b"GET /aaaaab:cd", "request_line_too_long"),
        // A bad method byte after the limit, and one after the request line.
        (b"GETGETGETGET:", "request_line_too_long"),
        (b"\r\n\r\r\nA:B\r\n\r\n", "request_line_rejected"),
        // A long line, and too many of them, after the head is too large.
        (
            b"GET / X\r\nA: 1\r\nB: 1\r\nC: 1\r\nD: 1\r\nE: 1\r\nLong: 123456789\r\n\r\n",
            "head_too_large",
        ),
    ] {
        let whole = verdict(&parse_request(input, &p));
        let slow = (1..=input.len()).find_map(|n| verdict(&parse_request(&input[..n], &p)));
        assert_eq!(slow, whole);
        let (_, _, anomaly) = whole.expect("a verdict");
        let name = serde_json::to_string(&anomaly).expect("JSON");
        assert!(name.contains(first), "{name}, not {first}");
    }
    // Without a grammar, a header line after a request line of one CR is not the method.
    p.non_http.request_line_rules = None;
    let input = b"\r\n\r\r\nA:B\r\n\r\n";
    let whole = verdict(&parse_request(input, &p));
    let slow = (1..=input.len()).find_map(|n| verdict(&parse_request(&input[..n], &p)));
    assert_eq!(slow, whole);
    let (_, _, anomaly) = whole.expect("a verdict");
    assert!(!matches!(anomaly, Some(Anomaly::InvalidMethodByte { .. })));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn parser_never_panics_and_is_lossless(input in prop::collection::vec(any::<u8>(), 0..2048)) {
        check_parsed(&input, &ConnPolicy::default());
        check_parsed(&input, &small_policy());
    }

    #[test]
    fn a_head_reads_the_same_however_it_arrives(
        input in headish(),
        policy in grammar_policy(),
    ) {
        check_parsed(&input, &policy);
        let slow = (1..=input.len())
            .find_map(|n| verdict(&parse_request(&input[..n], &policy)));
        prop_assert_eq!(slow, verdict(&parse_request(&input, &policy)));
    }

    #[test]
    fn requestish_input_is_lossless(input in requestish()) {
        check_parsed(&input, &ConnPolicy::default());
        check_parsed(&input, &small_policy());
        let mut p = small_policy();
        p.parse.http09_simple_request = false;
        p.non_http.cutoff_on_invalid_method_byte = true;
        p.parse.framing_precedence = FramingPrecedence::ContentLength;
        check_parsed(&input, &p);
    }

    #[test]
    fn chunked_bodies_round_trip_through_plan_and_parser(
        chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..40), 0..8),
        upper in any::<bool>(),
        width in 0usize..6,
    ) {
        let spec = ChunkedSpec {
            chunks: chunks.iter().map(|c| ChunkSpec { data: c.clone().into(), ..ChunkSpec::default() }).collect(),
            hex_case: if upper { HexCase::Upper } else { HexCase::Lower },
            size_width: width,
            ..ChunkedSpec::default()
        };
        let body = Payload::Message(Message::new("x").with_body(BodySpec::Chunked(spec))).to_bytes();
        // Drop the fake "x\r\n\r\n" head and put the body behind a request head.
        let body = &body[5..];
        let mut input = b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        input.extend_from_slice(body);
        match parse_request(&input, &ConnPolicy::default()) {
            Parsed::Request { request, consumed } => {
                prop_assert_eq!(consumed, input.len());
                prop_assert!(request.body.complete);
                prop_assert_eq!(request.body.data.to_vec(), chunks.concat());
                prop_assert_eq!(request.body.raw.as_slice(), body);
            }
            other => prop_assert!(false, "{:?}", other),
        }
    }
}

/// A policy that answers on the deciding byte of a version, with a byte-level grammar.
fn deciding_policy() -> ConnPolicy {
    let digits = |min, max, max_value| Repeat {
        set: ByteSet::classes(&[ByteClass::Digit]),
        min,
        max,
        max_value,
    };
    let dot = Repeat {
        set: ByteSet::of("."),
        min: 1,
        max: Some(1),
        max_value: None,
    };
    let mut p = small_policy();
    p.non_http.request_line_rules = Some(RequestLineRules {
        version_prefix: "HTTP/".into(),
        version_pattern: Some(vec![digits(1, None, None), dot, digits(1, None, Some(999))]),
        cr_requires_lf: true,
        ..RequestLineRules::default()
    });
    p.parse.version.max_digits = 3;
    p.parse.version.minor_max = Some(999);
    p.parse.version.major_decides_above = Some(1);
    p.parse.version.answer_on_deciding_byte = true;
    p
}

fn versionish() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        8 => prop::sample::select(vec![
            "HTTP/", "HTTP/", "1", "2", "3", "0", "9", ".", " ", " ", "/", "x", "\r\n", "\r\n",
            "\n", "\r", "\t", "GET", "Host: a\r\n",
        ])
        .prop_map(|s| s.as_bytes().to_vec()),
        1 => prop::collection::vec(any::<u8>(), 1..3),
    ];
    let start = prop::sample::select(vec!["GET / ", "GET /a ", "\r\nGET / ", "G", ""]);
    (start, prop::collection::vec(piece, 0..24)).prop_map(|(start, pieces)| {
        let mut v = start.as_bytes().to_vec();
        v.extend(pieces.into_iter().flatten());
        v
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    /// Byte by byte or all at once: the same refusal, or the same request line; only how much
    /// of the head came with the deciding byte may differ.
    #[test]
    fn a_version_decides_the_same_however_it_arrives(
        input in versionish(),
        (at_byte, at_line_end, nothing_after) in any::<(bool, bool, bool)>(),
    ) {
        let mut p = deciding_policy();
        p.parse.version.answer_on_deciding_byte = at_byte;
        if let Some(rules) = p.non_http.request_line_rules.as_mut() {
            rules.reject_at_line_end = at_line_end;
            rules.after_version = nothing_after.then(ByteSet::default);
        }
        check_parsed_prefix(&input, &p);
        let slow = (1..=input.len())
            .map(|n| parse_request(&input[..n], &p))
            .find(|r| !matches!(r, Parsed::Incomplete));
        match (slow, parse_request(&input, &p)) {
            (None, Parsed::Incomplete) => {}
            (Some(Parsed::Unparseable(a)), Parsed::Unparseable(b)) => {
                prop_assert_eq!(a.cause, b.cause);
                prop_assert_eq!(a.anomalies.first(), b.anomalies.first());
            }
            (Some(Parsed::Request { request: a, .. }), Parsed::Request { request: b, .. }) => {
                prop_assert!(b.head.raw.starts_with(&a.head.raw), "{:?} {:?}", a.head.raw, b.head.raw);
                prop_assert_eq!(&a.head.method, &b.head.method);
                prop_assert_eq!(&a.head.target, &b.head.target);
                // The digits after the deciding one change the number, not the decision.
                let above = |r: &Request| r.head.parsed_version.map(|v| v.major > 1);
                prop_assert_eq!(above(&a), above(&b));
            }
            (a, b) => prop_assert!(false, "{:?} {:?}", a, b),
        }
    }
}

/// `check_parsed` for a policy whose requests may end inside the head.
fn check_parsed_prefix(input: &[u8], policy: &ConnPolicy) {
    match parse_request(input, policy) {
        Parsed::Request { request, consumed } => {
            assert!(consumed <= input.len());
            assert!(input.starts_with(&request.head.raw));
            assert!(request.anomalies.len() <= policy.limits.max_anomalies + 1);
        }
        Parsed::Unparseable(u) => assert_eq!(u.raw.as_slice(), input),
        Parsed::Incomplete => {}
    }
}

/// Plans a handler may pick, indexed by the input.
fn plan_for(i: &ExchangeInput, pick: u8) -> ResponsePlan {
    let after = match pick % 6 {
        0 | 1 => After::KeepAlive,
        2 => After::Close,
        3 => After::HalfClose { linger_ms: 50 },
        4 => After::Hang { duration_ms: 20 },
        _ => After::Reset,
    };
    let delay = u64::from(pick % 3) * 10;
    ResponsePlan::raw(format!("R{}", i.index))
        .delayed(delay)
        .then(after)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(160))]

    #[test]
    fn engine_always_terminates_with_bounded_buffers(
        chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..200), 0..8),
        prefix in prop::sample::select(vec![
            &b""[..],
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: 300\r\n\r\n",
            b"GET / HTTP/3",
            b"POST / HTTP/2\r\nContent-Length: 300\r\n\r\nabc",
        ]),
        pick in any::<u8>(),
        close_client in any::<bool>(),
        gap_ms in 0u64..300,
        delegate in any::<bool>(),
        deciding in any::<bool>(),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        rt.block_on(async move {
            let mut policy = small_policy();
            policy.timeouts.initial_idle = Some(TimeoutRule::close_after(1_000));
            policy.timeouts.keepalive_idle = Some(TimeoutRule::close_after(1_000));
            policy.timeouts.header = Some(TimeoutRule {
                after_ms: 2_000,
                on_fire: if delegate { OnTimeout::Delegate } else { OnTimeout::Close },
            });
            policy.timeouts.body = Some(TimeoutRule::close_after(2_000));
            if deciding {
                let d = deciding_policy();
                policy.non_http.request_line_rules = d.non_http.request_line_rules;
                policy.parse.version = d.parse.version;
            }
            if delegate {
                policy.eof.incomplete_head = OnEof::Delegate;
                policy.eof.incomplete_body = OnEof::Delegate;
                policy.leftover.after_framing_error = FramingErrorAction::Continue;
            }
            let max_head = policy.limits.max_head;
            let read_chunk = policy.limits.read_chunk;
            let max_wire = policy.limits.max_body_wire as usize;
            let h = TestHandler::new(move |i| plan_for(i, pick));
            let (mut c, task) = start(policy, h.clone());
            let total: usize = prefix.len() + chunks.iter().map(Vec::len).sum::<usize>();
            let writer = tokio::spawn(async move {
                let _ = c.write_all(prefix).await;
                for ch in chunks {
                    if c.write_all(&ch).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(gap_ms)).await;
                }
                if close_client {
                    let _ = c.shutdown().await;
                }
                // Keep reading so the server never blocks on a full pipe.
                let _ = tokio::io::copy(&mut c, &mut tokio::io::sink()).await;
            });
            let summary = tokio::time::timeout(Duration::from_secs(3_600), task)
                .await
                .expect("connection must terminate")
                .unwrap();
            writer.abort();
            assert!(summary.bytes_in <= total as u64);
            for e in h.events() {
                match e {
                    HttpEvent::RequestReceived { request, .. } => {
                        assert!(request.head.raw.len() <= max_head);
                        assert!(request.body.raw.len() <= max_wire + read_chunk);
                    }
                    HttpEvent::Unparseable { input, .. } => {
                        assert!(input.raw.len() <= max_head + read_chunk);
                    }
                    _ => {}
                }
            }
            let last = h.events().last().cloned();
            assert!(matches!(last, Some(HttpEvent::ConnectionEnded { .. })));
        });
    }
}

#[test]
fn engine_survives_a_flood_with_default_limits() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    rt.block_on(async {
        let h = TestHandler::new(|_| ResponsePlan::raw("x"));
        let (mut c, task) = start(ConnPolicy::default(), h.clone());
        let flood = vec![b'A'; 1024 * 1024];
        let writer = tokio::spawn(async move {
            let _ = c.write_all(&flood).await;
            let _ = tokio::io::copy(&mut c, &mut tokio::io::sink()).await;
        });
        let s = tokio::time::timeout(Duration::from_secs(3_600), task)
            .await
            .unwrap()
            .unwrap();
        writer.abort();
        // One request line that never ends: the engine stops reading at the limit.
        assert_eq!(s.end, EndReason::FramingError);
        let limits = Limits::default();
        assert!(s.bytes_in <= (limits.max_request_line + limits.read_chunk) as u64);
        let _ = Arc::strong_count(&h);
    });
}
