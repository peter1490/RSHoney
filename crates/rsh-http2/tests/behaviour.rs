//! Engine behaviour driven by the illustrative personas, observed with a raw frame client.

mod common;

use bytes::{BufMut, Bytes, BytesMut};
use common::*;
use rsh_base::{CapturedSecret, ConnInfo, TlsSummary};
use rsh_http2::frame::{self, Frame, FrameHeader, SettingEntry, SettingId, flags, kind};
use rsh_http2::{
    BodyFraming, CloseReason, EntryMode, ErrorCode, H2Event, Reaction, Response, ResponsePlan,
    StreamEnd, Violation,
};

fn raw_frame(kind: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut b = BytesMut::new();
    FrameHeader {
        length: payload.len() as u32,
        kind,
        flags,
        stream_id: sid,
        reserved: false,
    }
    .encode(&mut b);
    b.put_slice(payload);
    b.to_vec()
}

fn goaway_of(frames: &[RawFrame]) -> Option<(u32, ErrorCode, Bytes)> {
    frames.iter().find_map(|f| match f.decode() {
        Frame::Goaway {
            last_stream_id,
            code,
            debug,
        } => Some((last_stream_id, code, debug)),
        _ => None,
    })
}

fn rst_of(frames: &[RawFrame], sid: u32) -> Option<ErrorCode> {
    frames.iter().find_map(|f| match f.decode() {
        Frame::RstStream { stream_id, code } if stream_id == sid => Some(code),
        _ => None,
    })
}

fn data_sizes(frames: &[RawFrame], sid: u32) -> Vec<(usize, bool)> {
    frames
        .iter()
        .filter(|f| f.header.kind == kind::DATA && f.header.stream_id == sid)
        .map(|f| (f.payload.len(), f.header.flags & flags::END_STREAM != 0))
        .collect()
}

fn body_handler(len: usize) -> std::sync::Arc<TestHandler> {
    TestHandler::new(move |_| ResponsePlan::Respond(Response::new(200).body(vec![b'x'; len])))
}

fn is_end_of(sid: u32) -> impl Fn(&RawFrame) -> bool {
    move |f: &RawFrame| f.header.stream_id == sid && f.header.flags & flags::END_STREAM != 0
}

#[tokio::test]
async fn ping_is_acknowledged_with_the_same_payload() {
    let (mut c, task) = start(alpha(), TestHandler::hello());
    c.handshake().await;
    let mut b = BytesMut::new();
    frame::encode_ping(&mut b, false, *b"12345678");
    c.send(&b).await;
    let frames = c.frames_until(|f| f.header.kind == kind::PING).await;
    let ping = frames.last().expect("ping");
    assert_eq!(ping.header.flags, flags::ACK);
    assert_eq!(&ping.payload[..], b"12345678");
    drop(c);
    task.await.expect("join");
}

#[tokio::test]
async fn data_frames_follow_the_persona() {
    let (mut c, task) = start(alpha(), body_handler(20_000));
    c.handshake().await;
    c.get(1, "/").await;
    let frames = c.frames_until(is_end_of(1)).await;
    assert_eq!(
        data_sizes(&frames, 1),
        vec![(8192, false), (8192, false), (3616, true)]
    );
    drop(c);
    task.await.expect("join");

    let (mut c, task) = start(beta(), body_handler(20_000));
    c.handshake().await;
    c.get(1, "/").await;
    let frames = c.frames_until(is_end_of(1)).await;
    assert_eq!(
        data_sizes(&frames, 1),
        vec![(16_384, false), (3616, false), (0, true)]
    );
    drop(c);
    task.await.expect("join");
}

#[tokio::test]
async fn handler_controls_frame_sizes_trailers_and_end() {
    let h = TestHandler::new(|r| {
        let mut resp = Response::new(200).body("abcdefghij");
        resp.framing = BodyFraming::Sizes(vec![1, 0, 5]);
        if r.path().is_some_and(|p| p == "/trailers") {
            resp.trailers = vec![rf("grpc-status", "0")];
        }
        if r.path().is_some_and(|p| p == "/reset") {
            resp.end = StreamEnd::Reset {
                code: ErrorCode::CANCEL,
            };
        }
        ResponsePlan::Respond(resp)
    });
    let (mut c, task) = start(alpha(), h);
    c.handshake().await;
    c.get(1, "/").await;
    let frames = c.frames_until(is_end_of(1)).await;
    assert_eq!(
        data_sizes(&frames, 1),
        vec![(1, false), (0, false), (5, false), (4, true)]
    );
    c.get(3, "/trailers").await;
    let frames = c.frames_until(is_end_of(3)).await;
    let last = frames.last().expect("trailers");
    assert_eq!(last.header.kind, kind::HEADERS);
    assert_eq!(
        decode_fields(&mut c.decoder, &frames[0].payload)[0],
        (":status".into(), "200".into())
    );
    assert_eq!(
        decode_fields(&mut c.decoder, &last.payload),
        vec![("grpc-status".to_owned(), "0".to_owned())]
    );
    assert!(data_sizes(&frames, 3).iter().all(|(_, end)| !end));
    c.get(5, "/reset").await;
    let frames = c.frames_until(|f| f.header.kind == kind::RST_STREAM).await;
    assert_eq!(rst_of(&frames, 5), Some(ErrorCode::CANCEL));
    assert!(data_sizes(&frames, 5).iter().all(|(_, end)| !end));
    drop(c);
    task.await.expect("join");
}

#[tokio::test]
async fn empty_body_policies_differ() {
    let empty = || TestHandler::new(|_| ResponsePlan::Respond(Response::new(204)));
    let (mut c, task) = start(alpha(), empty());
    c.handshake().await;
    c.get(1, "/").await;
    let frames = c.frames_until(is_end_of(1)).await;
    let last = frames.last().expect("frame");
    assert_eq!(last.header.kind, kind::HEADERS);
    drop(c);
    task.await.expect("join");

    let (mut c, task) = start(beta(), empty());
    c.handshake().await;
    c.get(1, "/").await;
    let frames = c.frames_until(is_end_of(1)).await;
    assert_eq!(data_sizes(&frames, 1), vec![(0, true)]);
    drop(c);
    task.await.expect("join");
}

#[tokio::test]
async fn protocol_errors_get_rfc_or_persona_reactions() {
    // RFC default: DATA on stream 0 is a connection PROTOCOL_ERROR.
    let (mut c, task) = start(alpha(), TestHandler::hello());
    c.handshake().await;
    c.send(&raw_frame(kind::DATA, 0, 0, b"x")).await;
    let frames = c.frames_until_close().await;
    let (_, code, debug) = goaway_of(&frames).expect("goaway");
    assert_eq!(code, ErrorCode::PROTOCOL_ERROR);
    assert!(debug.is_empty());
    let s = task.await.expect("join");
    assert_eq!(
        s.close,
        CloseReason::Violation {
            violation: Violation::StreamIdRequired
        }
    );

    // Persona override: custom code and debug data.
    let mut p = alpha();
    p.errors.reactions.insert(
        Violation::StreamIdRequired,
        Reaction::Goaway {
            code: ErrorCode(0x1234),
            debug: "custom".into(),
            followed_by: None,
        },
    );
    let (mut c, task) = start(p, TestHandler::hello());
    c.handshake().await;
    c.send(&raw_frame(kind::DATA, 0, 0, b"x")).await;
    let (_, code, debug) = goaway_of(&c.frames_until_close().await).expect("goaway");
    assert_eq!((code, &debug[..]), (ErrorCode(0x1234), &b"custom"[..]));
    task.await.expect("join");

    // Persona override: silent close.
    let mut p = alpha();
    p.errors
        .reactions
        .insert(Violation::StreamIdRequired, Reaction::Close);
    let (mut c, task) = start(p, TestHandler::hello());
    c.handshake().await;
    c.send(&raw_frame(kind::DATA, 0, 0, b"x")).await;
    assert!(goaway_of(&c.frames_until_close().await).is_none());
    task.await.expect("join");

    // Bad PING length: FRAME_SIZE_ERROR.
    let (mut c, task) = start(beta(), TestHandler::hello());
    c.handshake().await;
    c.send(&raw_frame(kind::PING, 0, 0, b"1234567")).await;
    let (_, code, _) = goaway_of(&c.frames_until_close().await).expect("goaway");
    assert_eq!(code, ErrorCode::FRAME_SIZE_ERROR);
    task.await.expect("join");
}

#[tokio::test]
async fn concurrent_stream_limit_refuses_streams() {
    let (mut c, task) = start(alpha(), TestHandler::new(|_| ResponsePlan::NoResponse));
    c.handshake().await;
    for sid in [1, 3, 5, 7, 9] {
        c.get(sid, "/").await;
    }
    let frames = c.frames_until(|f| f.header.kind == kind::RST_STREAM).await;
    assert_eq!(rst_of(&frames, 9), Some(ErrorCode::REFUSED_STREAM));
    drop(c);
    let s = task.await.expect("join");
    assert_eq!(s.requests, 4);
}

#[tokio::test]
async fn rapid_reset_is_bounded_and_answered_per_persona() {
    let h = TestHandler::new(|_| ResponsePlan::NoResponse);
    let (mut c, task) = start(beta(), h);
    c.handshake().await;
    let mut sid = 1;
    for _ in 0..10 {
        c.get(sid, "/").await;
        let mut b = BytesMut::new();
        frame::encode_rst_stream(&mut b, sid, ErrorCode::CANCEL);
        c.send(&b).await;
        sid += 2;
    }
    let (last, code, debug) = goaway_of(&c.frames_until_close().await).expect("goaway");
    assert_eq!(code, ErrorCode::ENHANCE_YOUR_CALM);
    assert_eq!(&debug[..], b"beta: too many resets");
    assert_eq!(last, 11, "beta reports the highest stream seen");
    let s = task.await.expect("join");
    assert_eq!(s.client_resets, 6);
}

#[tokio::test]
async fn continuation_flood_is_bounded() {
    let (mut c, task) = start(alpha(), TestHandler::hello());
    c.handshake().await;
    let block = c.block(&[(":method", "GET"), (":scheme", "http"), (":path", "/")]);
    let mut b = raw_frame(kind::HEADERS, flags::END_STREAM, 1, &block);
    for _ in 0..20 {
        b.extend(raw_frame(kind::CONTINUATION, 0, 1, b""));
    }
    c.send(&b).await;
    let (_, code, _) = goaway_of(&c.frames_until_close().await).expect("goaway");
    assert_eq!(code, ErrorCode::ENHANCE_YOUR_CALM, "alpha fallback");
    let s = task.await.expect("join");
    assert_eq!(s.requests, 0);

    // Beta's fallback is a silent close.
    let (mut c, task) = start(beta(), TestHandler::hello());
    c.handshake().await;
    let block = c.block(&[(":method", "GET"), (":scheme", "http"), (":path", "/")]);
    let mut b = raw_frame(kind::HEADERS, 0, 1, &block);
    for _ in 0..20 {
        b.extend(raw_frame(kind::CONTINUATION, 0, 1, b"\x82"));
    }
    c.send(&b).await;
    assert!(goaway_of(&c.frames_until_close().await).is_none());
    let s = task.await.expect("join");
    assert_eq!(
        s.close,
        CloseReason::Violation {
            violation: Violation::ContinuationFlood
        }
    );
}

#[tokio::test]
async fn settings_and_ping_floods_are_bounded() {
    let (mut c, task) = start(alpha(), TestHandler::hello());
    c.handshake().await;
    let mut b = BytesMut::new();
    for _ in 0..30 {
        frame::encode_settings(&mut b, false, &[]);
    }
    c.send(&b).await;
    let frames = c.frames_until_close().await;
    let acks = frames
        .iter()
        .filter(|f| f.header.kind == kind::SETTINGS && f.header.flags == flags::ACK)
        .count();
    assert_eq!(
        acks, 10,
        "limit is 10 per window, the handshake one included"
    );
    assert_eq!(
        goaway_of(&frames).map(|g| g.1),
        Some(ErrorCode::ENHANCE_YOUR_CALM)
    );
    task.await.expect("join");

    let (mut c, task) = start(beta(), TestHandler::hello());
    c.handshake().await;
    let mut b = BytesMut::new();
    for i in 0..30u8 {
        frame::encode_ping(&mut b, false, [i; 8]);
    }
    c.send(&b).await;
    let frames = c.frames_until_close().await;
    let acks = frames
        .iter()
        .filter(|f| f.header.kind == kind::PING)
        .count();
    assert_eq!(acks, 5);
    let s = task.await.expect("join");
    assert_eq!(
        s.close,
        CloseReason::Violation {
            violation: Violation::PingFlood
        }
    );
}

#[tokio::test]
async fn http1_on_an_h2_endpoint() {
    let req = b"GET / HTTP/1.1\r\nHost: decoy.test\r\n\r\n";
    let (mut c, task) = start(beta(), TestHandler::hello());
    c.send(req).await;
    let all = c.read_exact_bytes(4096).await;
    assert_eq!(
        all,
        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let s = task.await.expect("join");
    assert_eq!(s.mode, EntryMode::Http1Rejected);

    let h = TestHandler::hello();
    let (mut c, task) = start(alpha(), h.clone());
    c.send(req).await;
    let frames = c.frames_until_close().await;
    assert_eq!(frames[0].header.kind, kind::SETTINGS);
    let (_, code, debug) = goaway_of(&frames).expect("goaway");
    assert_eq!(code, ErrorCode::PROTOCOL_ERROR);
    assert_eq!(&debug[..], b"alpha: HTTP/1 on h2 endpoint");
    task.await.expect("join");
    assert!(h.events().iter().any(|e| matches!(
        e,
        H2Event::Http1Request { method, upgrade_h2c: false, .. } if method == "GET"
    )));
}

#[tokio::test]
async fn garbage_instead_of_a_preface() {
    let (mut c, task) = start(alpha(), TestHandler::hello());
    c.send(b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03")
        .await;
    let (_, code, debug) = goaway_of(&c.frames_until_close().await).expect("goaway");
    assert_eq!(code, ErrorCode::PROTOCOL_ERROR);
    assert_eq!(&debug[..], b"alpha: bad preface");
    let s = task.await.expect("join");
    assert_eq!(s.mode, EntryMode::BadPreface);
}

#[tokio::test]
async fn client_fingerprint_material_is_reported() {
    let h = TestHandler::hello();
    let (mut c, task) = start(beta(), h.clone());
    let mut b = BytesMut::from(&frame::PREFACE[..]);
    frame::encode_settings(
        &mut b,
        false,
        &[
            SettingEntry {
                id: SettingId::HEADER_TABLE_SIZE,
                value: 65_536,
            },
            SettingEntry {
                id: SettingId::ENABLE_PUSH,
                value: 0,
            },
            SettingEntry {
                id: SettingId::INITIAL_WINDOW_SIZE,
                value: 6_291_456,
            },
            SettingEntry {
                id: SettingId::MAX_HEADER_LIST_SIZE,
                value: 262_144,
            },
        ],
    );
    frame::encode_window_update(&mut b, 0, 15_663_105);
    b.put_slice(&raw_frame(kind::PRIORITY, 0, 3, &[0, 0, 0, 0, 200]));
    b.put_slice(&raw_frame(kind::PRIORITY, 0, 5, &[0x80, 0, 0, 3, 100]));
    c.send(&b).await;
    let block = c.block(&[
        (":method", "GET"),
        (":authority", "decoy.test"),
        (":scheme", "https"),
        (":path", "/"),
        ("user-agent", "probe/1.0"),
    ]);
    let mut payload = vec![0x80, 0, 0, 0, 255];
    payload.extend_from_slice(&block);
    c.send(&raw_frame(
        kind::HEADERS,
        flags::END_STREAM | flags::END_HEADERS | flags::PRIORITY,
        1,
        &payload,
    ))
    .await;
    c.frames_until(is_end_of(1)).await;
    drop(c);
    let s = task.await.expect("join");
    let fp = s.fingerprint.expect("fingerprint");
    assert_eq!(fp.settings.len(), 4);
    assert_eq!(fp.window_update, Some(15_663_105));
    assert_eq!(fp.priorities.len(), 2);
    assert_eq!(
        fp.pseudo_order,
        vec![":method", ":authority", ":scheme", ":path"]
    );
    assert_eq!(fp.header_order, vec!["user-agent"]);
    assert_eq!(fp.first_headers_flags, Some(0x25));
    assert_eq!(
        fp.frames_before_request,
        vec![
            kind::SETTINGS,
            kind::WINDOW_UPDATE,
            kind::PRIORITY,
            kind::PRIORITY,
            kind::HEADERS
        ]
    );
    assert_eq!(
        fp.akamai_text(),
        "1:65536;2:0;4:6291456;6:262144|15663105|3:0:0:201,5:1:3:101|m,a,s,p"
    );
    assert!(
        h.events()
            .iter()
            .any(|e| matches!(e, H2Event::ClientFingerprint(f) if f.window_update.is_some()))
    );
}

#[tokio::test]
async fn h2c_upgrade_serves_the_request_on_stream_one() {
    let h = TestHandler::hello();
    let (mut c, task) = start(beta(), h.clone());
    c.send(
        b"POST /up HTTP/1.1\r\nHost: decoy.test\r\nContent-Length: 3\r\n\
          Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\
          HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\nabc",
    )
    .await;
    let resp101 =
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";
    let got = c.read_exact_bytes(resp101.len()).await;
    assert_eq!(got, resp101);
    c.handshake().await;
    let frames = c.frames_until(is_end_of(1)).await;
    assert_eq!(
        frames[0].header.kind,
        kind::SETTINGS,
        "preface after the client's"
    );
    let headers = frames
        .iter()
        .find(|f| f.header.kind == kind::HEADERS)
        .expect("headers");
    let fields = decode_fields(&mut c.decoder, &headers.payload);
    assert!(fields.contains(&("x-body-len".into(), "3".into())));
    drop(c);
    let s = task.await.expect("join");
    assert_eq!(s.mode, EntryMode::H2cUpgrade);
    let req = &h.requests()[0];
    assert!(req.meta.upgraded);
    assert_eq!(req.method().map(|m| &m[..]), Some(&b"POST"[..]));
    assert_eq!(req.authority().map(|m| &m[..]), Some(&b"decoy.test"[..]));
    let fp = s.fingerprint.expect("fp");
    assert!(fp.settings_via_upgrade);
    assert_eq!(fp.settings[0].value, 100);
}

#[tokio::test]
async fn basic_credentials_are_captured() {
    let h = TestHandler::hello();
    let (mut c, task) = start(alpha(), h.clone());
    c.handshake().await;
    let block = c.block(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "decoy.test"),
        (":path", "/admin"),
        ("authorization", "Basic YWRtaW46aHVudGVyMg=="),
    ]);
    let mut b = BytesMut::new();
    frame::encode_header_block(&mut b, 1, &block, true, 16_384);
    c.send(&b).await;
    c.frames_until(is_end_of(1)).await;
    drop(c);
    task.await.expect("join");
    let cred = h
        .events()
        .into_iter()
        .find_map(|e| match e {
            H2Event::Credential { credential, .. } => Some(credential),
            _ => None,
        })
        .expect("credential");
    assert_eq!(cred.mechanism, "basic");
    assert_eq!(cred.username.as_deref(), Some("admin"));
    assert_eq!(
        cred.secret,
        CapturedSecret::Plaintext {
            password: "hunter2".into()
        }
    );
}

#[tokio::test]
async fn malformed_request_is_reset_or_delivered_per_persona() {
    let send_bad = |c: &mut RawClient| {
        let block = c.block(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            ("X-Upper", "1"),
        ]);
        let mut b = BytesMut::new();
        frame::encode_header_block(&mut b, 1, &block, true, 16_384);
        b
    };
    let (mut c, task) = start(alpha(), TestHandler::hello());
    c.handshake().await;
    let b = send_bad(&mut c);
    c.send(&b).await;
    let frames = c.frames_until(|f| f.header.kind == kind::RST_STREAM).await;
    assert_eq!(rst_of(&frames, 1), Some(ErrorCode::PROTOCOL_ERROR));
    drop(c);
    task.await.expect("join");

    let h = TestHandler::hello();
    let (mut c, task) = start(beta(), h.clone());
    c.handshake().await;
    let b = send_bad(&mut c);
    c.send(&b).await;
    c.frames_until(is_end_of(1)).await;
    drop(c);
    task.await.expect("join");
    assert_eq!(
        h.requests()[0].anomalies,
        vec![Violation::UppercaseHeaderName]
    );
}

#[tokio::test]
async fn response_waits_for_flow_control_window() {
    let (mut c, task) = start(alpha(), body_handler(300));
    let mut b = BytesMut::from(&frame::PREFACE[..]);
    frame::encode_settings(
        &mut b,
        false,
        &[SettingEntry {
            id: SettingId::INITIAL_WINDOW_SIZE,
            value: 100,
        }],
    );
    c.send(&b).await;
    c.get(1, "/").await;
    let frames = c
        .frames_until(|f| f.header.kind == kind::DATA && f.header.stream_id == 1)
        .await;
    assert_eq!(data_sizes(&frames, 1), vec![(100, false)]);
    let mut probe = [0u8; 1];
    use tokio::io::AsyncReadExt;
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), c.io.read(&mut probe))
            .await
            .is_err(),
        "no DATA beyond the window"
    );
    let mut b = BytesMut::new();
    frame::encode_window_update(&mut b, 1, 500);
    c.send(&b).await;
    let frames = c.frames_until(is_end_of(1)).await;
    assert_eq!(data_sizes(&frames, 1), vec![(200, true)]);
    drop(c);
    task.await.expect("join");
}

#[tokio::test]
async fn request_body_is_credited_per_persona() {
    let h = TestHandler::hello();
    let (mut c, task) = start(alpha(), h.clone());
    c.handshake().await;
    let block = c.block(&[(":method", "POST"), (":scheme", "http"), (":path", "/up")]);
    let mut b = BytesMut::new();
    frame::encode_header_block(&mut b, 1, &block, false, 16_384);
    for i in 0..3 {
        frame::encode_data(&mut b, 1, &[b'a'; 16_384], i == 2, 0);
    }
    c.send(&b).await;
    let frames = c.frames_until(is_end_of(1)).await;
    let updates: Vec<(u32, u32)> = frames
        .iter()
        .filter_map(|f| match f.decode() {
            Frame::WindowUpdate {
                stream_id,
                increment,
            } => Some((stream_id, increment)),
            _ => None,
        })
        .collect();
    // Alpha's preface update first, then a threshold of 32768 on both levels; the stream
    // is not credited once it has ended.
    assert_eq!(updates, vec![(0, 983_041), (0, 32_768), (1, 32_768)]);
    drop(c);
    task.await.expect("join");
    assert_eq!(h.requests()[0].body.len(), 3 * 16_384);
}

#[tokio::test(start_paused = true)]
async fn idle_timeout_reaction_is_persona_driven() {
    let mut p = alpha();
    p.timeouts.idle_ms = 1_000;
    p.errors.reactions.insert(
        Violation::IdleTimeout,
        Reaction::Goaway {
            code: ErrorCode::NO_ERROR,
            debug: "idle".into(),
            followed_by: None,
        },
    );
    let (mut c, task) = start(p, TestHandler::hello());
    c.handshake().await;
    let (_, code, debug) = goaway_of(&c.frames_until_close().await).expect("goaway");
    assert_eq!((code, &debug[..]), (ErrorCode::NO_ERROR, &b"idle"[..]));
    let s = task.await.expect("join");
    assert_eq!(
        s.close,
        CloseReason::Violation {
            violation: Violation::IdleTimeout
        }
    );
}

#[tokio::test(start_paused = true)]
async fn handler_delays_and_goaway_plan() {
    let h = TestHandler::new(|r| {
        if r.path().is_some_and(|p| p == "/bye") {
            ResponsePlan::Goaway {
                code: ErrorCode::NO_ERROR,
                debug: "bye".into(),
                delay_ms: 0,
            }
        } else {
            let mut resp = Response::new(200).body("slow");
            resp.delay_ms = 2_000;
            ResponsePlan::Respond(resp)
        }
    });
    let (mut c, task) = start(alpha(), h);
    c.handshake().await;
    let t0 = tokio::time::Instant::now();
    c.get(1, "/").await;
    c.frames_until(is_end_of(1)).await;
    assert!(t0.elapsed() >= std::time::Duration::from_millis(2_000));
    c.get(3, "/bye").await;
    let (last, code, debug) = goaway_of(&c.frames_until_close().await).expect("goaway");
    assert_eq!(
        (last, code, &debug[..]),
        (3, ErrorCode::NO_ERROR, &b"bye"[..])
    );
    let s = task.await.expect("join");
    assert_eq!(s.close, CloseReason::Handler);
}

#[tokio::test]
async fn client_goaway_and_unknown_frames() {
    let h = TestHandler::hello();
    let (mut c, task) = start(beta(), h.clone());
    c.handshake().await;
    c.send(&raw_frame(0xfa, 0x3, 0, b"ext")).await;
    let mut b = BytesMut::new();
    frame::encode_goaway(&mut b, 0, ErrorCode::NO_ERROR, b"client bye", 16_384);
    c.send(&b).await;
    let frames = c.frames_until_close().await;
    assert!(goaway_of(&frames).is_none(), "beta closes without replying");
    let s = task.await.expect("join");
    assert_eq!(s.close, CloseReason::ClientGoaway);
    assert_eq!(s.goaway_received.expect("goaway").debug, "client bye");
    assert!(h.events().iter().any(|e| matches!(
        e,
        H2Event::UnknownFrame {
            kind: 0xfa,
            length: 3,
            ..
        }
    )));
}

#[tokio::test]
async fn tls_connections_accept_the_preface_without_prior_knowledge() {
    let mut p = beta();
    p.cleartext.prior_knowledge = false;
    let mut conn = ConnInfo::for_test();
    conn.tls = Some(TlsSummary {
        version: "TLSv1.3".into(),
        cipher_suite: "TLS_AES_128_GCM_SHA256".into(),
        sni: Some("decoy.test".into()),
        alpn: Some("h2".into()),
    });
    let (mut c, task) = start_with_conn(p.clone(), TestHandler::hello(), conn);
    c.handshake().await;
    c.get(1, "/").await;
    c.frames_until(is_end_of(1)).await;
    drop(c);
    assert_eq!(task.await.expect("join").mode, EntryMode::Tls);

    // Cleartext without prior knowledge: the preface is treated as an HTTP/1 request.
    let (mut c, task) = start(p, TestHandler::hello());
    c.handshake().await;
    let all = c.read_exact_bytes(4096).await;
    assert!(all.starts_with(b"HTTP/1.1 400"));
    assert_eq!(task.await.expect("join").mode, EntryMode::Http1Rejected);
}

#[tokio::test]
async fn data_on_closed_and_idle_streams() {
    let (mut c, task) = start(alpha(), TestHandler::hello());
    c.handshake().await;
    c.get(1, "/").await;
    c.frames_until(is_end_of(1)).await;
    // Stream 1 is closed: STREAM_CLOSED stream error.
    c.send(&raw_frame(kind::DATA, 0, 1, b"late")).await;
    let frames = c.frames_until(|f| f.header.kind == kind::RST_STREAM).await;
    assert_eq!(rst_of(&frames, 1), Some(ErrorCode::STREAM_CLOSED));
    // Stream 7 is idle: connection PROTOCOL_ERROR.
    c.send(&raw_frame(kind::DATA, 0, 7, b"early")).await;
    let (last, code, _) = goaway_of(&c.frames_until_close().await).expect("goaway");
    assert_eq!((last, code), (1, ErrorCode::PROTOCOL_ERROR));
    task.await.expect("join");
}

/// RFC 9113 §8.8.1 to §8.8.4: the simple request and response, the request split over
/// HEADERS, CONTINUATION and DATA, and the response with a body.
#[tokio::test]
async fn rfc9113_message_examples() {
    let h = TestHandler::new(|r| {
        let resp = if r.method().is_some_and(|m| m == "GET") {
            Response::new(304).header("etag", "\"xyzzy\"")
        } else {
            Response::new(200)
                .header("content-type", "image/jpeg")
                .header("content-length", "123")
                .body(vec![7; 123])
        };
        ResponsePlan::Respond(resp)
    });
    let (mut c, task) = start(alpha(), h.clone());
    c.handshake().await;

    let get = c.block(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.org"),
        (":path", "/resource"),
        ("host", "example.org"),
        ("accept", "image/jpeg"),
    ]);
    let bytes = raw_frame(
        kind::HEADERS,
        flags::END_STREAM | flags::END_HEADERS,
        1,
        &get,
    );
    c.send(&bytes).await;
    let frames = c.frames_until(is_end_of(1)).await;
    let head = frames.last().expect("response");
    assert_eq!(head.header.kind, kind::HEADERS);
    assert_eq!(head.header.flags, flags::END_STREAM | flags::END_HEADERS);
    assert_eq!(
        decode_fields(&mut c.decoder, &head.payload),
        [
            (":status".into(), "304".into()),
            ("etag".into(), "\"xyzzy\"".into())
        ]
    );

    let post = c.block(&[
        (":method", "POST"),
        (":authority", "example.org"),
        (":path", "/resource"),
        (":scheme", "https"),
        ("content-type", "image/jpeg"),
        ("host", "example.org"),
        ("content-length", "123"),
    ]);
    let (first, rest) = post.split_at(post.len() / 2);
    let mut bytes = raw_frame(kind::HEADERS, 0, 3, first);
    bytes.extend(raw_frame(kind::CONTINUATION, flags::END_HEADERS, 3, rest));
    bytes.extend(raw_frame(kind::DATA, flags::END_STREAM, 3, &[9; 123]));
    c.send(&bytes).await;
    let frames = c.frames_until(is_end_of(3)).await;
    let head = frames
        .iter()
        .find(|f| f.header.kind == kind::HEADERS)
        .expect("response");
    assert_eq!(head.header.flags, flags::END_HEADERS);
    decode_fields(&mut c.decoder, &head.payload);
    assert_eq!(data_sizes(&frames, 3), [(123, true)]);
    drop(c);
    let s = task.await.expect("join");
    assert!(s.violations.is_empty(), "{:?}", s.violations);
    let got = h.requests();
    assert_eq!(got[1].body, vec![9; 123]);
    assert_eq!(
        got[1].field("content-type").map(|v| &v[..]),
        Some(&b"image/jpeg"[..])
    );
    assert_eq!(got[1].meta.header_frames, 2);
}

/// A request the persona answers itself does not reach the handler, and is still recorded:
/// its fields as sent, the credential in them, and the anomaly.
#[tokio::test(start_paused = true)]
async fn a_request_refused_by_the_persona_is_recorded() {
    let mut p = alpha();
    p.request_checks.path_origin_form = true;
    p.errors.reactions.insert(
        Violation::InvalidPath,
        Reaction::Respond {
            status: 400,
            headers: vec![
                ("server".into(), "x".into()),
                ("date".into(), "{date}".into()),
            ],
            body: "bad".into(),
            goaway_on_later_literal_names: None,
        },
    );
    let handler = TestHandler::hello();
    let (mut c, task) = start(p, handler.clone());
    c.handshake().await;
    let block = c.block(&[
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", "decoy.test"),
        (":path", "admin"),
        ("authorization", "Basic cm9vdDp0b29y"),
    ]);
    let mut b = BytesMut::new();
    frame::encode_header_block(&mut b, 1, &block, true, 16_384);
    c.send(&b).await;
    let frames = c
        .frames_until(|f| f.header.kind == kind::DATA && f.header.flags & flags::END_STREAM != 0)
        .await;
    let head = frames
        .iter()
        .find(|f| f.header.kind == kind::HEADERS)
        .expect("response");
    let fields = decode_fields(&mut c.decoder, &head.payload);
    assert_eq!(fields[0], (":status".into(), "400".into()));
    assert!(
        fields
            .iter()
            .any(|(n, v)| n == "date" && v.ends_with("GMT"))
    );
    assert_eq!(&frames.last().expect("data").payload[..], b"bad");
    assert!(handler.requests().is_empty());
    let events = handler.events();
    let refused = events.iter().find_map(|e| match e {
        H2Event::RequestRefused {
            violation,
            status,
            fields,
            ..
        } => Some((*violation, *status, fields.clone())),
        _ => None,
    });
    let (violation, status, fields) = refused.expect("RequestRefused");
    assert_eq!((violation, status), (Violation::InvalidPath, 400));
    assert!(
        fields
            .iter()
            .any(|f| f.name.as_ref() == b":path" && f.value.as_ref() == b"admin")
    );
    assert!(events.iter().any(|e| matches!(
        e,
        H2Event::Credential { credential, .. }
            if credential.username.as_deref() == Some("root")
                && credential.secret == (CapturedSecret::Plaintext { password: "toor".into() })
    )));
    drop(c);
    let _ = task.await;
}
