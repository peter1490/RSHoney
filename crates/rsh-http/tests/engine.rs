//! Connection-engine behaviour over in-memory streams, with tokio's clock paused.

mod common;

use std::time::Duration;

use common::*;
use rsh_http::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

fn req(i: &ExchangeInput) -> &Request {
    i.request().expect("a request")
}

#[tokio::test(start_paused = true)]
async fn keep_alive_two_requests_exact_bytes_and_events() {
    let h = TestHandler::new(|i| match req(i).head.target.as_slice() {
        b"/a" => ok("A"),
        _ => ok("B").then(After::Close),
    });
    let (mut c, task) = start(ConnPolicy::default(), h.clone());
    c.write_all(b"GET /a HTTP/1.1\r\nHost: x\r\nX-Odd-CASE: v\r\n\r\n")
        .await
        .unwrap();
    let first = read_n(&mut c, 39).await;
    assert_eq!(
        text(&first),
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA"
    );
    c.write_all(b"GET /b HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let rest = read_to_close(&mut c).await;
    assert_eq!(text(&rest), "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nB");
    let s = task.await.unwrap();
    assert_eq!(s.exchanges, 2);
    assert_eq!(s.requests, 2);
    assert_eq!(
        s.end,
        EndReason::Plan {
            after: After::Close
        }
    );
    assert_eq!(s.bytes_out, 78);

    let inputs = h.inputs();
    let r0 = req(&inputs[0]);
    assert_eq!(r0.head.headers[1].name, "X-Odd-CASE");
    assert_eq!(
        r0.head.raw,
        "GET /a HTTP/1.1\r\nHost: x\r\nX-Odd-CASE: v\r\n\r\n"
    );
    assert!(r0.anomalies.is_empty());
    assert_eq!(inputs[1].index, 1);

    let kinds: Vec<&'static str> = h
        .events()
        .iter()
        .map(|e| match e {
            HttpEvent::RequestReceived { .. } => "req",
            HttpEvent::ResponseSent { .. } => "resp",
            HttpEvent::ConnectionEnded { .. } => "end",
            _ => "other",
        })
        .collect();
    assert_eq!(kinds, ["req", "resp", "req", "resp", "end"]);
    let json = serde_json::to_string(&h.events()).unwrap();
    let back: Vec<HttpEvent> = serde_json::from_str(&json).unwrap();
    assert_eq!(back, h.events());
}

#[tokio::test(start_paused = true)]
async fn pipelined_requests_answered_in_order() {
    let h = TestHandler::new(|i| {
        let t = req(i).head.target.clone();
        ResponsePlan::raw(t.to_vec())
    });
    let (mut c, task) = start(ConnPolicy::default(), h.clone());
    c.write_all(b"GET /1 HTTP/1.1\r\nHost: x\r\n\r\nGET /2 HTTP/1.1\r\nHost: x\r\n\r\nGET /3 HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    c.shutdown().await.unwrap();
    let out = read_to_close(&mut c).await;
    assert_eq!(text(&out), "/1/2/3");
    let s = task.await.unwrap();
    assert_eq!(s.end, EndReason::ClientClosed);
    let inputs = h.inputs();
    assert!(
        req(&inputs[0])
            .anomalies
            .contains(&Anomaly::PipelinedData { len: 56 })
    );
    assert!(req(&inputs[2]).anomalies.is_empty());
}

#[tokio::test(start_paused = true)]
async fn pipelined_discard_and_close_policies() {
    let input = b"GET /1 HTTP/1.1\r\nHost: x\r\n\r\nGET /2 HTTP/1.1\r\nHost: x\r\n\r\n";
    for (action, expected, end) in [
        (LeftoverAction::Discard, "/1", EndReason::ClientClosed),
        (LeftoverAction::Close, "/1", EndReason::Leftover),
    ] {
        let mut p = ConnPolicy::default();
        p.leftover.pipelined = action;
        let h = TestHandler::new(|i| ResponsePlan::raw(req(i).head.target.to_vec()));
        let (mut c, task) = start(p, h.clone());
        c.write_all(input).await.unwrap();
        if action == LeftoverAction::Discard {
            // Give the engine time to answer and drop the leftover before closing.
            tokio::time::sleep(Duration::from_millis(10)).await;
            c.shutdown().await.unwrap();
        }
        let out = read_to_close(&mut c).await;
        assert_eq!(text(&out), expected);
        assert_eq!(task.await.unwrap().end, end);
    }
}

#[tokio::test(start_paused = true)]
async fn trailing_garbage_policy() {
    let mut p = ConnPolicy::default();
    p.leftover.garbage = LeftoverAction::Close;
    let h = TestHandler::new(|_| ok("x"));
    let (mut c, task) = start(p, h.clone());
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n\x00\x01\x02")
        .await
        .unwrap();
    let out = read_to_close(&mut c).await;
    assert!(text(&out).ends_with("\r\n\r\nx"));
    assert_eq!(task.await.unwrap().end, EndReason::Leftover);
    assert!(
        req(&h.inputs()[0])
            .anomalies
            .contains(&Anomaly::TrailingGarbage { len: 3 })
    );
}

#[tokio::test(start_paused = true)]
async fn trailing_garbage_processed_as_next_exchange() {
    let h = TestHandler::new(|i| match i.request() {
        Some(_) => ok("x"),
        None => ResponsePlan::raw("BAD").then(After::Close),
    });
    let (mut c, task) = start(ConnPolicy::default(), h.clone());
    // Nine bytes: enough for the engine to rule out an SMB header (which also starts with 0).
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n\x00\x01\x02\x03\x04\x05\x06\x07\x08")
        .await
        .unwrap();
    let out = read_to_close(&mut c).await;
    assert!(text(&out).ends_with("xBAD"));
    task.await.unwrap();
    assert!(
        req(&h.inputs()[0])
            .anomalies
            .contains(&Anomaly::TrailingGarbage { len: 9 })
    );
    let u = h.inputs()[1].unparseable().unwrap().clone();
    assert_eq!(u.raw, &[0u8, 1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(u.cause, UnparseableCause::NonHttp);
    assert_eq!(
        u.anomalies,
        vec![Anomaly::NonHttp(NonHttpKind::Binary { first_byte: 0 })]
    );
}

#[tokio::test(start_paused = true)]
async fn close_modes_fin_and_half_close() {
    // Close: FIN right after the response.
    let h = TestHandler::new(|_| ok("bye").then(After::Close));
    let (mut c, task) = start(ConnPolicy::default(), h);
    c.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
    assert!(text(&read_to_close(&mut c).await).ends_with("bye"));
    assert_eq!(
        task.await.unwrap().end,
        EndReason::Plan {
            after: After::Close
        }
    );

    // HalfClose: FIN, then the server keeps reading until the client closes or linger ends.
    let h = TestHandler::new(|_| ok("bye").then(After::HalfClose { linger_ms: 5_000 }));
    let (mut c, task) = start(ConnPolicy::default(), h.clone());
    c.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
    assert!(text(&read_to_close(&mut c).await).ends_with("bye"));
    // The server still reads: these bytes are discarded, not answered.
    c.write_all(b"more data").await.unwrap();
    let t0 = Instant::now();
    c.shutdown().await.unwrap();
    let s = task.await.unwrap();
    assert!(t0.elapsed() < Duration::from_millis(5_000));
    assert_eq!(
        s.end,
        EndReason::Plan {
            after: After::HalfClose { linger_ms: 5_000 }
        }
    );
    assert!(
        h.events()
            .contains(&HttpEvent::LingerDiscarded { bytes: 9 })
    );

    // HalfClose without client cooperation ends when the linger time passes.
    let h = TestHandler::new(|_| ResponsePlan::silent(After::HalfClose { linger_ms: 2_000 }));
    let (mut c, task) = start(ConnPolicy::default(), h);
    let t0 = Instant::now();
    c.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
    assert!(read_to_close(&mut c).await.is_empty());
    task.await.unwrap();
    assert_eq!(t0.elapsed(), Duration::from_millis(2_000));
}

#[tokio::test(start_paused = true)]
async fn hang_holds_the_connection_then_closes() {
    let h = TestHandler::new(|_| {
        ResponsePlan::silent(After::Hang {
            duration_ms: 30_000,
        })
    });
    let (mut c, task) = start(ConnPolicy::default(), h);
    let t0 = Instant::now();
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let out = read_to_close(&mut c).await;
    assert!(out.is_empty());
    assert_eq!(t0.elapsed(), Duration::from_millis(30_000));
    assert_eq!(
        task.await.unwrap().end,
        EndReason::Plan {
            after: After::Hang {
                duration_ms: 30_000
            }
        }
    );
}

#[tokio::test(start_paused = true)]
async fn reset_hands_the_stream_back() {
    let (mut client, server) = tokio::io::duplex(4096);
    let h = TestHandler::new(|_| ok("x").then(After::Reset));
    let task = tokio::spawn(serve_connection_with_abort(
        server,
        rsh_base::ConnInfo::for_test(),
        std::sync::Arc::new(ConnPolicy::default()),
        h,
        TokioEnv::shared(),
    ));
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let served = task.await.unwrap().unwrap();
    assert!(served.reset.is_some());
    assert_eq!(
        served.summary.end,
        EndReason::Plan {
            after: After::Reset
        }
    );
}

#[tokio::test]
async fn reset_over_tcp_is_an_rst() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let h = TestHandler::new(|_| ok("x").then(After::Reset));
        let served = serve_connection_with_abort(
            sock,
            rsh_base::ConnInfo::for_test(),
            std::sync::Arc::new(ConnPolicy::default()),
            h,
            std::sync::Arc::new(rsh_base::SystemEnv::new()),
        )
        .await
        .unwrap();
        let sock = served.reset.expect("stream handed back");
        sock.set_zero_linger().unwrap();
        drop(sock);
    });
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    server.await.unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 256];
    let err = loop {
        match c.read(&mut buf).await {
            Ok(0) => panic!("orderly close instead of reset; got {:?}", text(&got)),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) => break e,
        }
    };
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
}

#[tokio::test(start_paused = true)]
async fn take_over_gets_raw_stream_and_leftover() {
    let h = TestHandler::echoing(|_| {
        ResponsePlan::raw("HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n")
            .then(After::TakeOver)
    });
    let (mut c, task) = start(ConnPolicy::default(), h);
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: x\r\n\r\nEARLY")
        .await
        .unwrap();
    let head = read_n(&mut c, 48).await;
    assert_eq!(
        text(&head),
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n"
    );
    assert_eq!(text(&read_n(&mut c, 15).await), "LEFTOVER:EARLY\n");
    c.write_all(b"ping").await.unwrap();
    assert_eq!(text(&read_n(&mut c, 4).await), "ping");
    c.shutdown().await.unwrap();
    assert_eq!(task.await.unwrap().end, EndReason::TakenOver);
}

#[tokio::test(start_paused = true)]
async fn expect_100_continue_interim_before_body() {
    let h = TestHandler::with_before_body(
        |i| ResponsePlan::raw(req(i).body.data.to_vec()).then(After::Close),
        |_, _, info| {
            assert!(info.expect_continue);
            assert_eq!(info.framing, BodyFraming::ContentLength { len: 5 });
            BodyAction::Read {
                interim: vec![Interim {
                    delay_ms: 0,
                    payload: Payload::Raw {
                        segments: vec![Segment::new("HTTP/1.1 100 Continue\r\n\r\n")],
                    },
                }],
            }
        },
    );
    let (mut c, task) = start(ConnPolicy::default(), h.clone());
    c.write_all(
        b"POST /u HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n",
    )
    .await
    .unwrap();
    assert_eq!(
        text(&read_n(&mut c, 25).await),
        "HTTP/1.1 100 Continue\r\n\r\n"
    );
    c.write_all(b"hello").await.unwrap();
    assert_eq!(text(&read_to_close(&mut c).await), "hello");
    task.await.unwrap();
    assert!(h.events().iter().any(|e| matches!(
        e,
        HttpEvent::InterimSent {
            bytes: 25,
            complete: true,
            ..
        }
    )));
    assert!(req(&h.inputs()[0]).expect_continue);
}

#[tokio::test(start_paused = true)]
async fn early_response_drains_body_then_continues() {
    let h = TestHandler::with_before_body(
        |i| {
            ok("next").then(if req(i).head.target == "/2" {
                After::Close
            } else {
                After::KeepAlive
            })
        },
        |_, _, info| match info.framing {
            BodyFraming::ContentLength { len } if len > 3 => BodyAction::Respond {
                plan: ResponsePlan::raw("HTTP/1.1 413 Too Large\r\n\r\n"),
                drain_body: true,
            },
            _ => BodyAction::read(),
        },
    );
    let (mut c, task) = start(ConnPolicy::default(), h.clone());
    c.write_all(b"POST /1 HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(
        text(&read_n(&mut c, 26).await),
        "HTTP/1.1 413 Too Large\r\n\r\n"
    );
    c.write_all(b"0123456789GET /2 HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    assert!(text(&read_to_close(&mut c).await).ends_with("next"));
    task.await.unwrap();
    let drained = h.events().into_iter().find_map(|e| match e {
        HttpEvent::BodyDrained { raw, complete, .. } => Some((raw, complete)),
        _ => None,
    });
    assert_eq!(drained, Some((RawBytes::from("0123456789"), true)));
    let sources: Vec<PlanSource> = h
        .events()
        .iter()
        .filter_map(|e| match e {
            HttpEvent::ResponseSent { source, .. } => Some(*source),
            _ => None,
        })
        .collect();
    assert_eq!(sources, [PlanSource::BeforeBody, PlanSource::Handler]);
}

#[tokio::test(start_paused = true)]
async fn delays_shape_the_timeline() {
    let h = TestHandler::new(|_| ResponsePlan {
        delay_ms: 250,
        interim: vec![],
        response: Payload::Raw {
            segments: vec![
                Segment::new("HTTP/1.1 200 OK\r\n"),
                Segment::delayed(1_000, "Content-Length: 0\r\n\r\n"),
            ],
        },
        after: After::Close,
    });
    let (mut c, task) = start(ConnPolicy::default(), h.clone());
    let t0 = Instant::now();
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let first = read_n(&mut c, 17).await;
    assert_eq!(t0.elapsed(), Duration::from_millis(250));
    assert_eq!(text(&first), "HTTP/1.1 200 OK\r\n");
    let _ = read_to_close(&mut c).await;
    assert_eq!(t0.elapsed(), Duration::from_millis(1_250));
    task.await.unwrap();
    let sent = h.events().into_iter().find_map(|e| match e {
        HttpEvent::ResponseSent {
            first_byte_us,
            last_byte_us,
            bytes,
            ..
        } => Some((first_byte_us, last_byte_us, bytes)),
        _ => None,
    });
    assert_eq!(sent, Some((Some(250_000), Some(1_250_000), 38)));
}

#[tokio::test(start_paused = true)]
async fn idle_timeout_closes_silently_at_the_configured_time() {
    let mut p = ConnPolicy::default();
    p.timeouts.initial_idle = Some(TimeoutRule::close_after(7_000));
    let h = TestHandler::new(|_| ok("never"));
    let (mut c, task) = start(p, h.clone());
    let t0 = Instant::now();
    assert!(read_to_close(&mut c).await.is_empty());
    assert_eq!(t0.elapsed(), Duration::from_millis(7_000));
    assert_eq!(
        task.await.unwrap().end,
        EndReason::Timeout { phase: Phase::Idle }
    );
    assert!(h.inputs().is_empty());
}

#[tokio::test(start_paused = true)]
async fn header_timeout_with_fixed_policy_plan() {
    let mut p = ConnPolicy::default();
    p.timeouts.header = Some(TimeoutRule {
        after_ms: 3_000,
        on_fire: OnTimeout::Plan {
            plan: ResponsePlan::raw("HTTP/1.1 408 Request Timeout\r\n\r\n"),
        },
    });
    let h = TestHandler::new(|_| ok("never"));
    let (mut c, task) = start(p, h.clone());
    let t0 = Instant::now();
    c.write_all(b"GET / HTTP/1.1\r\nHo").await.unwrap();
    let out = read_to_close(&mut c).await;
    assert_eq!(t0.elapsed(), Duration::from_millis(3_000));
    assert_eq!(text(&out), "HTTP/1.1 408 Request Timeout\r\n\r\n");
    // KeepAlive in a timeout plan is treated as close.
    assert_eq!(
        task.await.unwrap().end,
        EndReason::Timeout { phase: Phase::Head }
    );
    let u = h.events().into_iter().find_map(|e| match e {
        HttpEvent::Unparseable { input, .. } => Some(input),
        _ => None,
    });
    let u = u.unwrap();
    assert_eq!(u.raw, "GET / HTTP/1.1\r\nHo");
    assert_eq!(u.cause, UnparseableCause::Timeout { phase: Phase::Head });
    assert!(
        u.anomalies
            .contains(&Anomaly::IncompleteAtTimeout { phase: Phase::Head })
    );
    assert_eq!(u.partial.as_ref().unwrap().method, "GET");
}

#[tokio::test(start_paused = true)]
async fn header_timeout_delegated_to_handler() {
    let mut p = ConnPolicy::default();
    p.timeouts.header = Some(TimeoutRule {
        after_ms: 1_000,
        on_fire: OnTimeout::Delegate,
    });
    let h = TestHandler::new(|i| {
        assert!(i.unparseable().is_some());
        ResponsePlan::raw("T").then(After::Close)
    });
    let (mut c, task) = start(p, h.clone());
    c.write_all(b"GET").await.unwrap();
    assert_eq!(text(&read_to_close(&mut c).await), "T");
    task.await.unwrap();
    assert_eq!(h.inputs()[0].unparseable().unwrap().raw, "GET");
}

#[tokio::test(start_paused = true)]
async fn slow_client_within_timeout_is_served() {
    let mut p = ConnPolicy::default();
    p.timeouts.header = Some(TimeoutRule::close_after(10_000));
    let h = TestHandler::new(|_| ok("slow").then(After::Close));
    let (mut c, task) = start(p, h.clone());
    let request = b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n";
    for b in request {
        c.write_all(&[*b]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(text(&read_to_close(&mut c).await).ends_with("slow"));
    task.await.unwrap();
    let r = req(&h.inputs()[0]).clone();
    assert_eq!(r.head.raw, &request[..]);
    assert_eq!(r.timing.first_byte_us, 0);
    assert_eq!(r.timing.head_done_us, 100_000 * (request.len() as u64 - 1));
}

#[tokio::test(start_paused = true)]
async fn slow_client_beyond_header_timeout_is_cut() {
    let mut p = ConnPolicy::default();
    p.timeouts.header = Some(TimeoutRule::close_after(1_000));
    let h = TestHandler::new(|_| ok("never"));
    let (mut c, task) = start(p, h.clone());
    let writer = tokio::spawn(async move {
        for b in b"GET /slow HTTP/1.1\r\n" {
            if c.write_all(&[*b]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        c
    });
    let s = task.await.unwrap();
    assert_eq!(s.end, EndReason::Timeout { phase: Phase::Head });
    // The tenth write and the deadline coincide in virtual time; either may win.
    assert!((10..=11).contains(&s.bytes_in), "{}", s.bytes_in);
    let _ = writer.await;
}

#[tokio::test(start_paused = true)]
async fn body_timeout_and_eof_incomplete_body() {
    let mut p = ConnPolicy::default();
    p.timeouts.body = Some(TimeoutRule::close_after(2_000));
    let h = TestHandler::new(|_| ok("never"));
    let (mut c, task) = start(p, h.clone());
    c.write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n01234")
        .await
        .unwrap();
    assert!(read_to_close(&mut c).await.is_empty());
    assert_eq!(
        task.await.unwrap().end,
        EndReason::Timeout { phase: Phase::Body }
    );
    let r = h
        .events()
        .into_iter()
        .find_map(|e| match e {
            HttpEvent::RequestReceived { request, .. } => Some(request),
            _ => None,
        })
        .unwrap();
    assert_eq!(r.body.raw, "01234");
    assert!(!r.body.complete);

    // EOF mid-body, delegated: the half-closed client still gets an answer.
    let mut p = ConnPolicy::default();
    p.eof.incomplete_body = OnEof::Delegate;
    let h = TestHandler::new(|i| {
        assert!(!req(i).body.complete);
        ResponsePlan::raw("partial").then(After::Close)
    });
    let (mut c, task) = start(p, h.clone());
    c.write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n012")
        .await
        .unwrap();
    c.shutdown().await.unwrap();
    assert_eq!(text(&read_to_close(&mut c).await), "partial");
    task.await.unwrap();
    assert!(
        req(&h.inputs()[0])
            .anomalies
            .contains(&Anomaly::IncompleteAtEof { phase: Phase::Body })
    );
}

#[tokio::test(start_paused = true)]
async fn eof_incomplete_head_close_or_delegate() {
    let h = TestHandler::new(|_| ok("never"));
    let (mut c, task) = start(ConnPolicy::default(), h.clone());
    c.write_all(b"GET / HT").await.unwrap();
    c.shutdown().await.unwrap();
    assert!(read_to_close(&mut c).await.is_empty());
    assert_eq!(
        task.await.unwrap().end,
        EndReason::Eof { phase: Phase::Head }
    );
    assert!(h.inputs().is_empty());
    assert!(
        h.events()
            .iter()
            .any(|e| matches!(e, HttpEvent::Unparseable { .. }))
    );

    let mut p = ConnPolicy::default();
    p.eof.incomplete_head = OnEof::Delegate;
    let h = TestHandler::new(|_| ResponsePlan::raw("HTTP/1.1 400 Bad Request\r\n\r\n"));
    let (mut c, task) = start(p, h.clone());
    c.write_all(b"GET / HT").await.unwrap();
    c.shutdown().await.unwrap();
    assert_eq!(
        text(&read_to_close(&mut c).await),
        "HTTP/1.1 400 Bad Request\r\n\r\n"
    );
    task.await.unwrap();
    assert_eq!(
        h.inputs()[0].unparseable().unwrap().cause,
        UnparseableCause::Eof { phase: Phase::Head }
    );
}

#[tokio::test(start_paused = true)]
async fn tls_client_hello_on_plain_port() {
    // A TLS record header announcing 40 bytes, delivered in two parts.
    let mut hello = vec![0x16, 0x03, 0x01, 0x00, 0x28];
    hello.extend(std::iter::repeat_n(0xAB, 40));
    let h = TestHandler::new(|_| ResponsePlan::raw("HTTP/1.1 400 Bad Request\r\n\r\n"));
    let (mut c, task) = start(ConnPolicy::default(), h.clone());
    c.write_all(&hello[..20]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    c.write_all(&hello[20..]).await.unwrap();
    assert_eq!(
        text(&read_to_close(&mut c).await),
        "HTTP/1.1 400 Bad Request\r\n\r\n"
    );
    assert_eq!(task.await.unwrap().end, EndReason::FramingError);
    let u = h.inputs()[0].unparseable().unwrap().clone();
    assert_eq!(u.raw, hello.as_slice());
    assert_eq!(u.cause, UnparseableCause::NonHttp);
    assert_eq!(
        u.anomalies[0],
        Anomaly::NonHttp(NonHttpKind::Tls {
            content_type: 0x16,
            record_version: 0x0301,
            handshake: true,
            record_len: 40
        })
    );
}

#[tokio::test(start_paused = true)]
async fn ssh_banner_delivered_immediately() {
    let mut p = ConnPolicy::default();
    p.non_http.on_signature = SignatureAction::Deliver;
    let h = TestHandler::new(|_| ResponsePlan::silent(After::Close));
    let (mut c, task) = start(p, h.clone());
    c.write_all(b"SSH-2.0-Go\r\n").await.unwrap();
    let _ = read_to_close(&mut c).await;
    task.await.unwrap();
    let u = h.inputs()[0].unparseable().unwrap().clone();
    assert_eq!(u.anomalies, vec![Anomaly::NonHttp(NonHttpKind::Ssh)]);
    assert_eq!(u.raw, "SSH-2.0-Go\r\n");
}

#[tokio::test(start_paused = true)]
async fn cutoff_at_first_invalid_method_byte() {
    let mut p = ConnPolicy::default();
    p.non_http.cutoff_on_invalid_method_byte = true;
    let h = TestHandler::new(|_| ResponsePlan::raw("E").then(After::Close));
    let (mut c, task) = start(p, h.clone());
    // No line end ever arrives: only the cutoff can answer this.
    c.write_all(b"GE(T").await.unwrap();
    assert_eq!(text(&read_to_close(&mut c).await), "E");
    task.await.unwrap();
    let u = h.inputs()[0].unparseable().unwrap().clone();
    assert_eq!(u.cause, UnparseableCause::InvalidMethodByte);
    assert_eq!(
        u.anomalies[0],
        Anomaly::InvalidMethodByte {
            offset: 2,
            byte: b'('
        }
    );
}

#[tokio::test(start_paused = true)]
async fn head_limits_hand_over_the_prefix() {
    let mut p = ConnPolicy::default();
    p.limits.max_header_line = 64;
    let h = TestHandler::new(|_| ResponsePlan::raw("HTTP/1.1 431 x\r\n\r\n"));
    let (mut c, task) = start(p, h.clone());
    let mut big = b"GET / HTTP/1.1\r\nHost: x\r\nCookie: ".to_vec();
    big.extend(std::iter::repeat_n(b'a', 200));
    c.write_all(&big).await.unwrap();
    assert_eq!(text(&read_to_close(&mut c).await), "HTTP/1.1 431 x\r\n\r\n");
    assert_eq!(task.await.unwrap().end, EndReason::FramingError);
    let u = h.inputs()[0].unparseable().unwrap().clone();
    assert_eq!(u.cause, UnparseableCause::Limit);
    assert_eq!(
        u.anomalies[0],
        Anomaly::HeaderLineTooLong { line: 1, limit: 64 }
    );
    assert_eq!(u.raw, big.as_slice());
    assert_eq!(u.partial.unwrap().headers[0].name, "Host");
}

#[tokio::test(start_paused = true)]
async fn max_requests_marks_last_and_closes() {
    let p = ConnPolicy {
        max_requests: Some(2),
        ..ConnPolicy::default()
    };
    let h = TestHandler::new(|i| {
        if i.last_allowed {
            ResponsePlan::raw("last")
        } else {
            ResponsePlan::raw("more")
        }
    });
    let (mut c, task) = start(p, h.clone());
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(text(&read_to_close(&mut c).await), "morelast");
    assert_eq!(task.await.unwrap().end, EndReason::MaxRequests);
}

#[tokio::test(start_paused = true)]
async fn chunked_request_body() {
    let h = TestHandler::new(|i| ResponsePlan::raw(req(i).body.data.to_vec()).then(After::Close));
    let (mut c, task) = start(ConnPolicy::default(), h.clone());
    let body = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nX-Trailer: t\r\n\r\n";
    let mut msg = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    msg.extend_from_slice(body);
    for part in msg.chunks(7) {
        c.write_all(part).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(text(&read_to_close(&mut c).await), "Wikipedia");
    task.await.unwrap();
    let r = req(&h.inputs()[0]).clone();
    assert_eq!(r.body.raw, &body[..]);
    assert_eq!(r.body.trailers[0].value, "t");
    assert!(r.body.complete);
    assert!(r.timing.body_done_us.unwrap() > r.timing.head_done_us);
}

#[tokio::test(start_paused = true)]
async fn bad_chunk_framing_closes_after_response() {
    let h = TestHandler::new(|_| ResponsePlan::raw("HTTP/1.1 400 x\r\n\r\n"));
    let (mut c, task) = start(ConnPolicy::default(), h.clone());
    c.write_all(b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")
        .await
        .unwrap();
    assert_eq!(text(&read_to_close(&mut c).await), "HTTP/1.1 400 x\r\n\r\n");
    assert_eq!(task.await.unwrap().end, EndReason::FramingError);
    assert!(
        req(&h.inputs()[0])
            .anomalies
            .contains(&Anomaly::BadChunkSize { offset: 0 })
    );
}

#[tokio::test(start_paused = true)]
async fn framing_error_continue_desynchronises_like_a_lenient_server() {
    // CL.TE with TE precedence: the "body" after the chunked terminator becomes a request.
    let mut p = ConnPolicy::default();
    p.leftover.after_framing_error = FramingErrorAction::Continue;
    let h = TestHandler::new(|i| match i.request() {
        Some(r) => ResponsePlan::raw(format!("[{}]", text(&r.head.target))),
        None => ResponsePlan::silent(After::Close),
    });
    let (mut c, task) = start(p, h.clone());
    c.write_all(
        b"POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 40\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n",
    )
    .await
    .unwrap();
    c.shutdown().await.unwrap();
    assert_eq!(text(&read_to_close(&mut c).await), "[/a][/smuggled]");
    task.await.unwrap();
    assert!(
        req(&h.inputs()[0])
            .anomalies
            .contains(&Anomaly::ContentLengthWithTransferEncoding)
    );
}

#[tokio::test(start_paused = true)]
async fn http09_simple_request() {
    let h = TestHandler::new(|i| {
        let r = req(i);
        assert!(r.head.http09);
        ResponsePlan::raw("<html>0.9</html>").then(After::Close)
    });
    let (mut c, task) = start(ConnPolicy::default(), h.clone());
    c.write_all(b"GET /\r\n").await.unwrap();
    assert_eq!(text(&read_to_close(&mut c).await), "<html>0.9</html>");
    task.await.unwrap();
    assert!(
        req(&h.inputs()[0])
            .anomalies
            .contains(&Anomaly::Http09SimpleRequest)
    );
}

#[tokio::test(start_paused = true)]
async fn max_connection_duration_bounds_everything() {
    let mut p = ConnPolicy::default();
    p.timeouts.max_connection_ms = 5_000;
    let h = TestHandler::new(|_| {
        ResponsePlan::silent(After::Hang {
            duration_ms: 3_600_000,
        })
    });
    let (mut c, task) = start(p, h);
    let t0 = Instant::now();
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let s = task.await.unwrap();
    assert_eq!(s.end, EndReason::MaxDuration);
    assert_eq!(t0.elapsed(), Duration::from_millis(5_000));
    assert!(read_to_close(&mut c).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn send_timeout_when_client_never_reads() {
    let mut p = ConnPolicy::default();
    p.timeouts.send_ms = 2_000;
    let h = TestHandler::new(|_| ResponsePlan::raw(vec![b'x'; 100_000]));
    let (mut c, task) = start_with_buffer(p, h.clone(), 1024);
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let s = task.await.unwrap();
    assert_eq!(s.end, EndReason::SendTimeout);
    assert_eq!(s.bytes_out, 1024);
    assert!(h.events().iter().any(|e| matches!(
        e,
        HttpEvent::ResponseSent {
            complete: false,
            bytes: 1024,
            ..
        }
    )));
}

#[tokio::test(start_paused = true)]
async fn structured_chunked_response_on_the_wire() {
    let h = TestHandler::new(|_| {
        ResponsePlan::message(
            Message::new("HTTP/1.1 200 OK")
                .header("Transfer-Encoding", "chunked")
                .header("sErVeR", "x")
                .with_body(BodySpec::Chunked(ChunkedSpec {
                    chunks: vec![
                        ChunkSpec {
                            data: "hello".into(),
                            ..ChunkSpec::default()
                        },
                        ChunkSpec {
                            delay_ms: 500,
                            ext: ";e".into(),
                            data: " world".into(),
                            ..ChunkSpec::default()
                        },
                    ],
                    ..ChunkedSpec::default()
                })),
        )
        .then(After::Close)
    });
    let (mut c, task) = start(ConnPolicy::default(), h.clone());
    let t0 = Instant::now();
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let out = read_to_close(&mut c).await;
    assert_eq!(
        text(&out),
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nsErVeR: x\r\n\r\n5\r\nhello\r\n6;e\r\n world\r\n0\r\n\r\n"
    );
    assert_eq!(t0.elapsed(), Duration::from_millis(500));
    task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn invalid_policy_is_an_error() {
    let (_c, s) = tokio::io::duplex(64);
    let mut p = ConnPolicy::default();
    p.limits.read_chunk = 0;
    let r = serve_connection(
        s,
        rsh_base::ConnInfo::for_test(),
        std::sync::Arc::new(p),
        TestHandler::new(|_| ok("x")),
        TokioEnv::shared(),
    )
    .await;
    assert!(matches!(
        r,
        Err(HttpError::Policy(PolicyError::ZeroLimit("read_chunk")))
    ));
}

#[tokio::test(start_paused = true)]
async fn serve_future_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let (_c, s) = tokio::io::duplex(64);
    let fut = serve_connection(
        s,
        rsh_base::ConnInfo::for_test(),
        std::sync::Arc::new(ConnPolicy::default()),
        TestHandler::new(|_| ok("x")),
        TokioEnv::shared(),
    );
    assert_send(&fut);
}

#[tokio::test(start_paused = true)]
async fn basic_credentials_are_emitted() {
    let h = TestHandler::new(|_| {
        ResponsePlan::raw("HTTP/1.1 401 Unauthorized\r\n\r\n").then(After::Close)
    });
    let (mut c, task) = start(ConnPolicy::default(), h.clone());
    // admin:Passw0rd!
    c.write_all(
        b"GET /admin HTTP/1.1\r\nHost: x\r\nAuthorization: Basic YWRtaW46UGFzc3cwcmQh\r\n\r\n",
    )
    .await
    .unwrap();
    let _ = read_to_close(&mut c).await;
    task.await.unwrap();
    let cred = h.events().into_iter().find_map(|e| match e {
        HttpEvent::Credential {
            index: 0,
            header: 1,
            proxy: false,
            credential,
        } => Some(credential),
        _ => None,
    });
    let cred = cred.expect("credential event");
    assert_eq!(cred.mechanism, "basic");
    assert_eq!(cred.username.as_deref(), Some("admin"));
    assert_eq!(
        cred.secret,
        rsh_base::CapturedSecret::Plaintext {
            password: "Passw0rd!".into()
        }
    );
}

fn early_close_handler() -> std::sync::Arc<TestHandler> {
    TestHandler::with_before_body(
        |_| ok("late"),
        |_, _, _| BodyAction::RespondThenDrain {
            plan: ResponsePlan::raw("HTTP/1.1 405 Not Allowed\r\n\r\n").then(After::Close),
        },
    )
}

#[tokio::test(start_paused = true)]
async fn early_closing_answer_waits_for_the_body() {
    let h = early_close_handler();
    let (mut c, task) = start(ConnPolicy::default(), h.clone());
    c.write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(
        text(&read_n(&mut c, 28).await),
        "HTTP/1.1 405 Not Allowed\r\n\r\n"
    );
    // The connection stays open while the body is pending.
    let mut one = [0u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_secs(5), c.read(&mut one))
            .await
            .is_err()
    );
    let sent = Instant::now();
    c.write_all(b"hello").await.unwrap();
    assert!(read_to_close(&mut c).await.is_empty());
    assert!(sent.elapsed() < Duration::from_millis(50));
    let summary = task.await.unwrap();
    assert_eq!(
        summary.end,
        EndReason::Plan {
            after: After::Close
        }
    );
    let drained = h.events().into_iter().find_map(|e| match e {
        HttpEvent::BodyDrained { raw, complete, .. } => Some((raw, complete)),
        _ => None,
    });
    assert_eq!(drained, Some((RawBytes::from("hello"), true)));
    // The early plan answered; the body was never handed to `respond`.
    assert!(h.inputs().is_empty());
}

#[tokio::test(start_paused = true)]
async fn early_closing_answer_closes_at_the_body_timeout() {
    let h = early_close_handler();
    let mut policy = ConnPolicy::default();
    policy.timeouts.body = Some(TimeoutRule::close_after(5_000));
    let (mut c, task) = start(policy, h.clone());
    let begin = Instant::now();
    c.write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhe")
        .await
        .unwrap();
    assert_eq!(
        text(&read_to_close(&mut c).await),
        "HTTP/1.1 405 Not Allowed\r\n\r\n"
    );
    let waited = begin.elapsed();
    assert!(
        waited >= Duration::from_secs(5) && waited < Duration::from_secs(6),
        "{waited:?}"
    );
    task.await.unwrap();
    let drained = h.events().into_iter().find_map(|e| match e {
        HttpEvent::BodyDrained { raw, complete, .. } => Some((raw, complete)),
        _ => None,
    });
    assert_eq!(drained, Some((RawBytes::from("he"), false)));
}
