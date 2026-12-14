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

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn parser_never_panics_and_is_lossless(input in prop::collection::vec(any::<u8>(), 0..2048)) {
        check_parsed(&input, &ConnPolicy::default());
        check_parsed(&input, &small_policy());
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
        ]),
        pick in any::<u8>(),
        close_client in any::<bool>(),
        gap_ms in 0u64..300,
        delegate in any::<bool>(),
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
