//! Abuse the limits exist for: HPACK bombs, a window that never opens, frame floods, what
//! one client makes the engine hold or do over many streams; and h2c by Upgrade where the
//! persona does not offer it.

mod common;

use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use common::*;
use rsh_base::{BoxFuture, ConnInfo, TlsSummary};
use rsh_http2::frame::{self, Frame, FrameHeader, SettingEntry, SettingId, flags, kind};
use rsh_http2::{
    BodyChunk, ClientGoawayReaction, CloseReason, EntryMode, ErrorCode, H2Event, H2Handler,
    H2Persona, H2Request, PriorityMode, Reaction, Response, ResponsePlan, StreamingRequest,
    Violation,
};

fn raw(kind: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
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

fn goaway(frames: &[RawFrame]) -> Option<ErrorCode> {
    frames.iter().find_map(|f| match f.decode() {
        Frame::Goaway { code, .. } => Some(code),
        _ => None,
    })
}

#[tokio::test]
async fn a_header_block_of_references_does_not_expand_without_bound() {
    let mut p = alpha();
    p.errors.reactions.insert(
        Violation::HeaderListTooLarge,
        Reaction::RstStream {
            code: ErrorCode::REFUSED_STREAM,
        },
    );
    let h = TestHandler::hello();
    let (mut c, task) = start(p, h.clone());
    c.handshake().await;
    let big = "a".repeat(4_000);
    let fields = [
        (":method", "GET"),
        (":scheme", "http"),
        (":path", "/"),
        ("x-big", big.as_str()),
    ];
    // The field enters the dynamic table, then 16 000 one-byte references: 64 MB of list.
    let mut block = c.block(&fields).to_vec();
    block.extend(std::iter::repeat_n(0x80 | 62, 16_000));
    let mut b = BytesMut::new();
    frame::encode_header_block(&mut b, 1, &block, true, 16_384);
    c.send(&b).await;
    let frames = c.frames_until(|f| f.header.kind == kind::RST_STREAM).await;
    assert!(frames.iter().any(|f| matches!(
        f.decode(),
        Frame::RstStream {
            stream_id: 1,
            code: ErrorCode::REFUSED_STREAM
        }
    )));
    // The compression state survived: the same field, now one reference, is read back.
    let block = c.block(&fields);
    assert!(block.len() < 16, "the client refers to the table");
    let mut b = BytesMut::new();
    frame::encode_header_block(&mut b, 3, &block, true, 16_384);
    c.send(&b).await;
    c.frames_until(|f| f.header.stream_id == 3 && f.header.flags & flags::END_STREAM != 0)
        .await;
    drop(c);
    let s = task.await.expect("join");
    assert_eq!(s.violations, [Violation::HeaderListTooLarge]);
    assert!(s.peak_buffered_bytes < 200_000, "{}", s.peak_buffered_bytes);
    let got = h.requests();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].stream_id, 3);
    assert_eq!(got[0].field("x-big").map(|v| v.len()), Some(4_000));
}

/// A client preface whose streams may receive `window` bytes.
fn preface(window: u32) -> BytesMut {
    let mut b = BytesMut::from(&frame::PREFACE[..]);
    frame::encode_settings(
        &mut b,
        false,
        &[SettingEntry {
            id: SettingId::INITIAL_WINDOW_SIZE,
            value: window,
        }],
    );
    b
}

#[tokio::test]
async fn a_window_that_stays_closed_ends_the_stalled_response() {
    let mut p = alpha();
    p.timeouts.send_stall_ms = 100;
    let h = TestHandler::new(|_| ResponsePlan::Respond(Response::new(200).body(vec![b'x'; 100])));
    let (mut c, task) = start(p, h);
    c.send(&preface(1)).await;
    c.get(1, "/").await;
    let frames = c.frames_until_close().await;
    let sizes: Vec<usize> = frames
        .iter()
        .filter(|f| f.header.kind == kind::DATA)
        .map(|f| f.payload.len())
        .collect();
    assert_eq!(sizes, [1], "what the window allows, then nothing");
    assert_eq!(goaway(&frames), Some(ErrorCode::ENHANCE_YOUR_CALM));
    let s = task.await.expect("join");
    assert_eq!(s.violations, [Violation::SendStall]);
}

/// Sends `frame` `n` times after the handshake and returns the GOAWAY code and violations.
async fn flood(p: H2Persona, frame: Vec<u8>, n: usize) -> (Option<ErrorCode>, Vec<Violation>) {
    let h = TestHandler::new(|_| ResponsePlan::NoResponse);
    let (mut c, task) = start(p, h);
    c.handshake().await;
    let block = c.block(&[(":method", "POST"), (":scheme", "http"), (":path", "/")]);
    let mut bytes = raw(kind::HEADERS, flags::END_HEADERS, 1, &block);
    for _ in 0..n {
        bytes.extend_from_slice(&frame);
    }
    c.send(&bytes).await;
    let code = goaway(&c.frames_until_close().await);
    (code, task.await.expect("join").violations)
}

#[tokio::test]
async fn frame_floods_are_bounded() {
    let calm = Some(ErrorCode::ENHANCE_YOUR_CALM);
    // Alpha: 20 empty frames, 50 PRIORITY frames, 1000 WINDOW_UPDATEs a second.
    let (code, v) = flood(alpha(), raw(kind::DATA, 0, 1, b""), 100).await;
    assert_eq!((code, &v[..]), (calm, &[Violation::EmptyFrameFlood][..]));
    let priority = raw(kind::PRIORITY, 0, 3, &[0, 0, 0, 0, 15]);
    let (code, v) = flood(alpha(), priority, 200).await;
    assert_eq!((code, &v[..]), (calm, &[Violation::PriorityFlood][..]));
    let update = raw(kind::WINDOW_UPDATE, 0, 0, &1u32.to_be_bytes());
    let (code, v) = flood(alpha(), update, 2_000).await;
    assert_eq!((code, &v[..]), (calm, &[Violation::WindowUpdateFlood][..]));
    // RFC 9218 PRIORITY_UPDATE counts with PRIORITY.
    let mut p = alpha();
    p.data.priority = PriorityMode::Rfc9218;
    let (code, v) = flood(p, raw(0x10, 0, 0, &[0, 0, 0, 1, b'i']), 200).await;
    assert_eq!((code, &v[..]), (calm, &[Violation::PriorityFlood][..]));
}

#[tokio::test]
async fn resets_provoked_by_the_client_are_bounded() {
    let (mut c, task) = start(alpha(), TestHandler::hello());
    c.handshake().await;
    let mut bytes = Vec::new();
    for sid in (1u32..400).step_by(2) {
        // A request without `:path` is reset by the server.
        let block = c.block(&[(":method", "GET"), (":scheme", "http")]);
        bytes.extend(raw(
            kind::HEADERS,
            flags::END_HEADERS | flags::END_STREAM,
            sid,
            &block,
        ));
    }
    c.send(&bytes).await;
    let frames = c.frames_until_close().await;
    assert_eq!(goaway(&frames), Some(ErrorCode::ENHANCE_YOUR_CALM));
    let resets = frames
        .iter()
        .filter(|f| f.header.kind == kind::RST_STREAM)
        .count();
    assert!(resets <= 51, "{resets}");
    let s = task.await.expect("join");
    assert!(
        s.violations.contains(&Violation::ResetFlood),
        "{:?}",
        s.violations
    );
}

const UPGRADE: &[u8] = b"GET /up HTTP/1.1\r\nHost: decoy.test\r\n\
    Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\
    HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\n";

#[tokio::test]
async fn h2c_upgrade_happens_only_where_the_persona_offers_it() {
    // Alpha offers no upgrade; beta does, but never inside TLS.
    let mut tls = ConnInfo::for_test();
    tls.tls = Some(TlsSummary::default());
    for (persona, conn) in [(alpha(), ConnInfo::for_test()), (beta(), tls)] {
        let h = TestHandler::hello();
        let (mut c, task) = start_with_conn(persona, h.clone(), conn);
        c.send(UPGRADE).await;
        let first = Bytes::from(c.read_exact_bytes(12).await);
        assert!(!first.starts_with(b"HTTP/1.1 101"), "{first:?}");
        drop(c);
        let s = task.await.expect("join");
        assert_eq!(s.mode, EntryMode::Http1Rejected);
        assert!(h.requests().is_empty());
    }
}

/// The client's side of a connection that sends `first` and then `cycle` over and over, always
/// ready. It ends after 5 s so that a failing run does.
struct Endless {
    first: Vec<u8>,
    cycle: Vec<u8>,
    at: usize,
    began: std::time::Instant,
    /// Takes one byte per write, a tenth of a millisecond each, for those 5 s.
    slow_writes: bool,
}

impl tokio::io::AsyncRead for Endless {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.began.elapsed() < std::time::Duration::from_secs(5) {
            for _ in 0..buf.remaining().min(512) {
                let at = self.at;
                let past = at.saturating_sub(self.first.len()) % self.cycle.len();
                let byte = self.first.get(at).unwrap_or(&self.cycle[past]);
                buf.put_slice(std::slice::from_ref(byte));
                self.at += 1;
            }
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for Endless {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        b: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.slow_writes && self.began.elapsed() < std::time::Duration::from_secs(5) {
            std::thread::sleep(std::time::Duration::from_micros(100));
            return std::task::Poll::Ready(Ok(1));
        }
        std::task::Poll::Ready(Ok(b.len()))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn frames_without_a_pause_do_not_outlive_the_connection() {
    let mut p = alpha();
    p.timeouts.lifetime_ms = 50;
    p.goaway.linger_ms = 50;
    let io = Endless {
        first: [frame::PREFACE.to_vec(), raw(kind::SETTINGS, 0, 0, &[])].concat(),
        cycle: raw(0xfa, 0, 0, b"x"),
        at: 0,
        began: std::time::Instant::now(),
        slow_writes: false,
    };
    let env = std::sync::Arc::new(rsh_base::SystemEnv::new());
    let began = std::time::Instant::now();
    let summary = rsh_http2::serve_connection(
        io,
        ConnInfo::for_test(),
        std::sync::Arc::new(p),
        TestHandler::hello(),
        env,
    )
    .await
    .expect("served");
    let lifetime = CloseReason::Violation {
        violation: Violation::LifetimeExceeded,
    };
    assert_eq!(summary.close, lifetime);
    assert!(began.elapsed() < std::time::Duration::from_secs(4));
}

/// The limits before and around the frames hold too when nothing ever waits: an HTTP/1 head
/// without an end, an upgrade body, and a peer that takes one byte per write.
#[tokio::test]
async fn an_entry_or_a_write_without_a_pause_meets_its_limit() {
    let upgrade = b"POST / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, HTTP2-Settings\r\n\
        Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\nContent-Length: 900000000\r\n\r\n";
    let get = [
        frame::PREFACE.to_vec(),
        raw(kind::SETTINGS, 0, 0, &[]),
        raw(kind::HEADERS, 5, 1, &[0x82, 0x86, 0x84, 0x41, 1, b'a']),
    ]
    .concat();
    for (first, slow_writes) in [
        (b"GET /".to_vec(), false),
        (upgrade.to_vec(), false),
        (get, true),
    ] {
        let mut p = beta();
        p.timeouts.preface_ms = 50;
        p.timeouts.write_ms = 50;
        p.goaway.linger_ms = 50;
        p.limits.max_http1_head_bytes = 1 << 30;
        p.limits.max_request_body_bytes = 1 << 30;
        let io = Endless {
            first,
            cycle: raw(0xfa, 0, 0, b"x"),
            at: 0,
            began: std::time::Instant::now(),
            slow_writes,
        };
        let summary = rsh_http2::serve_connection(
            io,
            ConnInfo::for_test(),
            std::sync::Arc::new(p),
            TestHandler::new(|_| {
                ResponsePlan::Respond(Response::new(200).body(vec![b'z'; 60_000]))
            }),
            std::sync::Arc::new(rsh_base::SystemEnv::new()),
        )
        .await
        .expect("served");
        let expected = if slow_writes {
            CloseReason::WriteTimeout
        } else {
            CloseReason::Violation {
                violation: Violation::PrefaceTimeout,
            }
        };
        assert_eq!(summary.close, expected);
    }
}

/// Resets of one closed stream, and repeated GOAWAYs, are all legal to send: what they cost is
/// bounded.
#[tokio::test]
async fn resets_of_a_closed_stream_and_repeated_goaways_give_bounded_events() {
    for ignored in [false, true] {
        let mut p = alpha();
        p.limits.reset_flood.max = 50;
        p.limits.max_telemetry_items = 20;
        p.limits.max_anomaly_events_per_kind = 4;
        if ignored {
            p.errors
                .reactions
                .insert(Violation::ResetFlood, Reaction::Ignore);
        }
        let h = TestHandler::hello();
        let (mut c, task) = start(p, h.clone());
        c.handshake().await;
        c.get(1, "/").await;
        c.frames_until(|f| f.header.flags & flags::END_STREAM != 0 && f.header.stream_id == 1)
            .await;
        let cancel = raw(kind::RST_STREAM, 0, 1, &[0, 0, 0, 8]);
        c.send(&cancel.repeat(10_000)).await;
        if ignored {
            drop(c);
        } else {
            let frames = c.frames_until_close().await;
            assert!(goaway(&frames).is_some());
        }
        let summary = task.await.expect("join");
        let events = h.events();
        let resets = events
            .iter()
            .filter(|e| matches!(e, H2Event::StreamReset { .. }))
            .count();
        assert_eq!(resets, 20, "ignored {ignored}");
        assert!(events.len() < 60, "{} events", events.len());
        assert!(summary.violations.contains(&Violation::ResetFlood));
    }

    let mut p = alpha();
    p.limits.max_telemetry_items = 20;
    p.goaway.on_client_goaway = ClientGoawayReaction::FinishStreams;
    let h = TestHandler::hello();
    let (mut c, task) = start(p, h.clone());
    hold_stream(&mut c).await;
    let bye = raw(kind::GOAWAY, 0, 0, &[0; 8]);
    c.send(&bye.repeat(2_000)).await;
    // Opening the window lets the response out, and the connection ends.
    let mut b = BytesMut::new();
    let open = SettingEntry {
        id: SettingId::INITIAL_WINDOW_SIZE,
        value: 1 << 20,
    };
    frame::encode_settings(&mut b, false, &[open]);
    c.send(&b).await;
    c.frames_until_close().await;
    let summary = task.await.expect("join");
    assert_eq!(summary.client_goaways, 2_000, "all of them are counted");
    let goaways = h
        .events()
        .iter()
        .filter(|e| matches!(e, H2Event::ClientGoaway { .. }))
        .count();
    assert_eq!(goaways, 20);
}

/// A request whose response cannot be sent yet, so that the connection stays open.
async fn hold_stream(c: &mut RawClient) {
    let mut b = BytesMut::from(&frame::PREFACE[..]);
    let closed = SettingEntry {
        id: SettingId::INITIAL_WINDOW_SIZE,
        value: 0,
    };
    frame::encode_settings(&mut b, false, &[closed]);
    c.send(&b).await;
    c.get(1, "/").await;
}

// ---------------------------------------------------------------------------------------------
// What one connection holds, and what it costs, over all its streams
// ---------------------------------------------------------------------------------------------

/// The captured nginx 1.28.3 persona, which puts no bound on the number of request fields.
fn nginx_1283() -> H2Persona {
    persona(include_str!(
        "../../../profiles/h2/nginx/1.28.3/persona.yaml"
    ))
}

fn over_tls() -> ConnInfo {
    let mut conn = ConnInfo::for_test();
    conn.tls = Some(TlsSummary::default());
    conn
}

const PING: [u8; 17] = [0, 0, 8, kind::PING, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];

/// Sends a PING and reads up to its acknowledgement: all sent before has been processed.
async fn ping(c: &mut RawClient) -> Vec<RawFrame> {
    c.send(&PING).await;
    let frames = c
        .frames_until(|f| f.header.kind == kind::PING && f.header.flags & flags::ACK != 0)
        .await;
    assert_eq!(
        frames.last().map(|f| f.header.kind),
        Some(kind::PING),
        "no PING ACK"
    );
    frames
}

fn reset_streams(frames: &[RawFrame]) -> Vec<(u32, ErrorCode)> {
    frames
        .iter()
        .filter_map(|f| match f.decode() {
            Frame::RstStream { stream_id, code } => Some((stream_id, code)),
            _ => None,
        })
        .collect()
}

/// A POST (no END_STREAM) of `references` fields named `a`, one byte each on the wire: the
/// first is written and enters the dynamic table, the others name it there.
fn post_of_references(sid: u32, references: usize) -> Vec<u8> {
    // :method POST, :scheme http, :path /, then :authority and `a:` with indexing.
    let mut block = vec![0x83, 0x86, 0x84, 0x41, 10];
    block.extend_from_slice(b"decoy.test");
    block.extend_from_slice(&[0x40, 1, b'a', 0]);
    block.extend(std::iter::repeat_n(0xbe, references));
    let mut b = BytesMut::new();
    frame::encode_header_block(&mut b, sid, &block, false, 16_384);
    b.to_vec()
}

/// Two round trips: what the first PING's batch released is written by the second.
async fn settle(c: &mut RawClient) -> Vec<RawFrame> {
    let mut frames = ping(c).await;
    frames.extend(ping(c).await);
    frames
}

fn end_stream(sid: u32) -> Vec<u8> {
    raw(kind::DATA, flags::END_STREAM, sid, b"")
}

#[tokio::test]
async fn request_fields_held_over_all_streams_are_bounded() {
    let p = nginx_1283();
    // 31 000 fields are one request's to send; 4 MiB of header list is what they may all
    // hold.
    assert_eq!(p.limits.max_header_fields, None);
    assert_eq!(p.limits.max_held_header_list_size, 4 << 20);
    let h = TestHandler::hello();
    let (mut c, task) = start_with_conn(p, h.clone(), over_tls());
    c.handshake().await;
    let streams: Vec<u32> = (0..127).map(|i| 1 + 2 * i).collect();
    for &sid in &streams {
        c.send(&post_of_references(sid, 31_000)).await;
    }
    let frames = ping(&mut c).await;
    assert_eq!(goaway(&frames), None);
    let refused: Vec<u32> = streams[4..].to_vec();
    assert_eq!(
        reset_streams(&frames),
        refused
            .iter()
            .map(|&sid| (sid, ErrorCode::REFUSED_STREAM))
            .collect::<Vec<_>>()
    );
    // The four accepted complete, and the handler gets every field of each.
    for &sid in &streams[..4] {
        c.send(&end_stream(sid)).await;
    }
    ping(&mut c).await;
    let got = h.requests();
    assert_eq!(got.len(), 4);
    assert!(got.iter().all(|r| r.fields.len() == 31_005));
    // Their handlers have returned: the next request is taken again.
    c.send(&post_of_references(255, 31_000)).await;
    c.send(&end_stream(255)).await;
    let frames = ping(&mut c).await;
    assert_eq!(reset_streams(&frames), []);
    assert_eq!(h.requests().len(), 5);
    drop(c);
    let s = task.await.expect("join");
    assert_eq!(s.violations, vec![Violation::HeldHeadersExceeded; 123]);
}

/// Takes every request before its body and collects it: until the body ends, the request is
/// with the handler.
struct Streams(std::sync::Arc<TestHandler>);

impl H2Handler for Streams {
    fn handle<'a>(&'a self, conn: &'a ConnInfo, request: H2Request) -> BoxFuture<'a, ResponsePlan> {
        self.0.handle(conn, request)
    }

    fn stream_request(&self, _conn: &ConnInfo, _request: &H2Request) -> bool {
        true
    }

    fn on_event(&self, conn: &ConnInfo, event: &H2Event) {
        self.0.on_event(conn, event);
    }
}

#[tokio::test]
async fn requests_and_trailers_with_a_handler_are_held_until_it_returns_or_the_stream_ends() {
    let mut p = alpha();
    // A POST of `block` below is 180 bytes of list; its trailers are 140.
    p.limits.max_held_header_list_size = 400;
    let h = TestHandler::hello();
    let (client, server) = tokio::io::duplex(1 << 20);
    let handler = std::sync::Arc::new(Streams(h.clone()));
    let task = tokio::spawn(async move {
        rsh_http2::serve_connection(
            server,
            ConnInfo::for_test(),
            std::sync::Arc::new(p),
            handler,
            test_env(),
        )
        .await
        .expect("valid persona")
    });
    let mut c = RawClient::new(client);
    c.handshake().await;
    let fields = [
        (":method", "POST"),
        (":scheme", "http"),
        (":path", "/"),
        (":authority", "decoy.test"),
    ];
    let post = |c: &mut RawClient, sid: u32| {
        let block = c.block(&fields);
        let mut b = BytesMut::new();
        frame::encode_header_block(&mut b, sid, &block, false, 16_384);
        b.to_vec()
    };
    // Two fit, the third does not.
    for sid in [1, 3, 5] {
        let bytes = post(&mut c, sid);
        c.send(&bytes).await;
    }
    let frames = ping(&mut c).await;
    assert_eq!(reset_streams(&frames), [(5, ErrorCode::REFUSED_STREAM)]);
    // The client cancels one: its place is free.
    c.send(&raw(kind::RST_STREAM, 0, 1, &[0, 0, 0, 8])).await;
    let bytes = post(&mut c, 7);
    c.send(&bytes).await;
    let frames = ping(&mut c).await;
    assert_eq!(reset_streams(&frames), []);
    // Trailers count too: with 3 and 7 held there is no room for them.
    let trailers = c.block(&[("x-checksum", &"c".repeat(98))]);
    let mut b = BytesMut::new();
    frame::encode_header_block(&mut b, 3, &trailers, true, 16_384);
    c.send(&b).await;
    let frames = ping(&mut c).await;
    assert_eq!(reset_streams(&frames), [(3, ErrorCode::REFUSED_STREAM)]);
    assert!(h.requests().is_empty(), "no body has ended");
    c.send(&end_stream(7)).await;
    ping(&mut c).await;
    assert_eq!(h.requests().len(), 1);
    drop(c);
    let s = task.await.expect("join");
    assert_eq!(s.violations, vec![Violation::HeldHeadersExceeded; 2]);
}

#[tokio::test]
async fn one_request_is_taken_whatever_is_left_to_hold() {
    let mut p = alpha();
    p.limits.max_held_header_list_size = 1;
    let h = TestHandler::hello();
    let (mut c, task) = start(p, h.clone());
    c.handshake().await;
    for sid in [1, 3, 5] {
        c.get(sid, "/").await;
        c.frames_until(|f| f.header.stream_id == sid && f.header.flags & flags::END_STREAM != 0)
            .await;
    }
    drop(c);
    let s = task.await.expect("join");
    assert_eq!(s.violations, []);
    assert_eq!(h.requests().len(), 3);
}

#[tokio::test]
async fn request_bodies_held_over_all_streams_are_cut_short() {
    let mut p = alpha();
    p.limits.ping_flood.max = 1_000;
    p.limits.max_held_body_bytes = 10_000;
    let h = TestHandler::hello();
    let (mut c, task) = start(p, h.clone());
    c.handshake().await;
    let post = |c: &mut RawClient, sid: u32| {
        let block = c.block(&[(":method", "POST"), (":scheme", "http"), (":path", "/")]);
        let mut b = BytesMut::new();
        frame::encode_header_block(&mut b, sid, &block, false, 16_384);
        b.extend_from_slice(&raw(kind::DATA, 0, sid, &[b'x'; 8_000]));
        b.to_vec()
    };
    for sid in [1, 3, 5] {
        let bytes = post(&mut c, sid);
        c.send(&bytes).await;
    }
    for sid in [1, 3, 5] {
        c.send(&end_stream(sid)).await;
    }
    let frames = ping(&mut c).await;
    assert_eq!(reset_streams(&frames), [], "nothing is seen on the wire");
    // Answered: what they held is free for the next one.
    let bytes = post(&mut c, 7);
    c.send(&bytes).await;
    c.send(&end_stream(7)).await;
    ping(&mut c).await;
    let kept: Vec<(u32, usize, bool)> = h
        .requests()
        .iter()
        .map(|r| (r.stream_id, r.body.len(), r.meta.body_truncated))
        .collect();
    assert_eq!(
        kept,
        [
            (1, 8_000, false),
            (3, 2_000, true),
            (5, 0, true),
            (7, 8_000, false)
        ]
    );
    drop(c);
    let s = task.await.expect("join");
    assert_eq!(s.violations, []);

    // A stream above its own limit is reported as before, whatever the others hold.
    let mut p = alpha();
    p.limits.max_held_body_bytes = 1_000;
    p.limits.max_request_body_bytes = 7_000;
    let (mut c, task) = start(p, TestHandler::hello());
    c.handshake().await;
    let bytes = post(&mut c, 1);
    c.send(&bytes).await;
    let code = goaway(&c.frames_until_close().await);
    assert_eq!(code, Some(ErrorCode::ENHANCE_YOUR_CALM));
    let s = task.await.expect("join");
    assert_eq!(s.violations, [Violation::RequestBodyTooLarge]);
}

/// A GET whose `authorization` field enters the dynamic table and is then repeated by the
/// references of `repeats` (one byte each).
fn get_with_credentials(values: &[&str], repeats: &[u8]) -> Vec<u8> {
    let mut block = vec![0x82, 0x86, 0x84];
    for value in values {
        // `authorization` is static name 23.
        block.extend_from_slice(&[0x57, value.len() as u8]);
        block.extend_from_slice(value.as_bytes());
    }
    block.extend_from_slice(repeats);
    raw(
        kind::HEADERS,
        flags::END_HEADERS | flags::END_STREAM,
        1,
        &block,
    )
}

#[tokio::test]
async fn a_repeated_credential_is_not_reported_by_the_thousand() {
    // "user:pass" and "root:toor".
    let (a, b) = ("Basic dXNlcjpwYXNz", "Basic cm9vdDp0b29y");
    let count = async |block: Vec<u8>| {
        let mut p = alpha();
        p.limits.max_header_list_size = 1 << 20;
        let h = TestHandler::hello();
        let (mut c, task) = start(p, h.clone());
        c.handshake().await;
        c.send(&block).await;
        ping(&mut c).await;
        drop(c);
        task.await.expect("join");
        assert_eq!(h.requests().len(), 1);
        h.events()
            .iter()
            .filter(|e| matches!(e, H2Event::Credential { .. }))
            .count()
    };
    assert_eq!(count(get_with_credentials(&[a], &[0xbe; 10_000])).await, 1);
    // Two in turn are each a change: the events stop at `max_telemetry_items`.
    let turns = [0xbf, 0xbe].repeat(5_000);
    assert_eq!(count(get_with_credentials(&[a, b], &turns)).await, 64);
}

/// The time 300 000 frames of an unknown type, which are ignored, take after `requests`
/// requests.
async fn ignored_frames(h: std::sync::Arc<TestHandler>, window: u32, requests: u32) -> Duration {
    let (mut c, task) = start_with_conn(nginx_1283(), h.clone(), over_tls());
    c.send(&preface(window)).await;
    for i in 0..requests {
        c.get(1 + 2 * i, "/").await;
    }
    ping(&mut c).await;
    assert_eq!(h.requests().len(), requests as usize);
    let mut flood = raw(0xfa, 0, 0, b"").repeat(300_000);
    flood.extend_from_slice(&PING);
    let began = std::time::Instant::now();
    c.send(&flood).await;
    let frames = c.frames_until(|f| f.header.kind == kind::PING).await;
    let took = began.elapsed();
    assert_eq!(
        frames.last().map(|f| f.header.kind),
        Some(kind::PING),
        "no PING ACK within {took:?}"
    );
    drop(c);
    task.abort();
    took
}

/// 127 responses that wait may cost a look at each after a frame, not a turn for each. The
/// measure is the same flood on a connection without them, so a loaded machine shifts both:
/// a debug build takes about 10 times as long beside them, and took over 40 times as long
/// with a turn each.
async fn waiting_responses_cost_little(h: std::sync::Arc<TestHandler>, window: u32) {
    let alone = ignored_frames(TestHandler::hello(), window, 0).await;
    let beside = ignored_frames(h, window, 127).await;
    assert!(
        beside < alone * 25 + Duration::from_millis(500),
        "{beside:?} beside 127 waiting responses, {alone:?} without"
    );
}

/// Where responses are written between frames, those that wait must not get a turn each.
#[tokio::test]
async fn responses_that_wait_for_a_window_do_not_make_every_frame_costly() {
    waiting_responses_cost_little(TestHandler::hello(), 0).await;
}

#[tokio::test]
async fn delayed_responses_do_not_make_every_frame_costly() {
    let h = TestHandler::new(|_| {
        let mut response = Response::new(200).body("late");
        response.delay_ms = 60_000;
        ResponsePlan::Respond(response)
    });
    waiting_responses_cost_little(h, 65_535).await;
}

/// A response that found no window goes on when the connection window, its stream's window,
/// the initial window or the frame size allows it.
#[tokio::test]
async fn a_waiting_response_goes_on_when_it_can() {
    let data = |frames: &[RawFrame]| -> usize {
        frames
            .iter()
            .filter(|f| f.header.kind == kind::DATA)
            .map(|f| f.payload.len())
            .sum()
    };
    let setting = |id: SettingId, value: u32| {
        let mut b = BytesMut::new();
        frame::encode_settings(&mut b, false, &[SettingEntry { id, value }]);
        b.to_vec()
    };
    let update = |sid: u32, n: u32| raw(kind::WINDOW_UPDATE, 0, sid, &n.to_be_bytes());
    for inline in [false, true] {
        let mut p = alpha();
        p.limits.ping_flood.max = 1_000;
        p.data.respond_inline = inline;
        p.data.max_frame_size = 32_768;
        p.data.split_to_window = false;
        let h = TestHandler::new(|r| {
            let n = if r.field(":path").is_some_and(|p| &p[..] == b"/big") {
                100_000
            } else {
                30_000
            };
            ResponsePlan::Respond(Response::new(200).body(vec![b'x'; n]))
        });
        let (mut c, task) = start(p, h);
        let mut start_of = preface(0);
        start_of.extend_from_slice(&setting(SettingId::MAX_FRAME_SIZE, 65_536));
        c.send(&start_of).await;
        // Its stream window.
        c.get(1, "/").await;
        assert_eq!(data(&settle(&mut c).await), 0, "inline {inline}");
        c.send(&update(1, 30_000)).await;
        assert_eq!(data(&settle(&mut c).await), 30_000, "inline {inline}");
        // The initial window.
        c.get(3, "/").await;
        assert_eq!(data(&settle(&mut c).await), 0, "inline {inline}");
        c.send(&setting(SettingId::INITIAL_WINDOW_SIZE, 20_000))
            .await;
        assert_eq!(
            data(&settle(&mut c).await),
            0,
            "a frame of 30 000 bytes does not fit, inline {inline}"
        );
        // The frame size: cut to 16 384, a frame fits the window; the rest does after it.
        c.send(&setting(SettingId::MAX_FRAME_SIZE, 16_384)).await;
        assert_eq!(data(&settle(&mut c).await), 16_384, "inline {inline}");
        c.send(&update(3, 30_000)).await;
        assert_eq!(
            data(&settle(&mut c).await),
            30_000 - 16_384,
            "inline {inline}"
        );
        // The connection window: 65 535 by default, 60 000 of them used.
        c.send(&setting(SettingId::INITIAL_WINDOW_SIZE, 200_000))
            .await;
        settle(&mut c).await;
        let block = c.block(&[(":method", "GET"), (":scheme", "http"), (":path", "/big")]);
        let mut b = BytesMut::new();
        frame::encode_header_block(&mut b, 5, &block, true, 16_384);
        c.send(&b).await;
        assert_eq!(data(&settle(&mut c).await), 0, "inline {inline}");
        c.send(&update(0, 200_000)).await;
        assert_eq!(data(&settle(&mut c).await), 100_000, "inline {inline}");
        drop(c);
        task.await.expect("join");
    }
}

// ---------------------------------------------------------------------------------------------
// Responses larger than the output buffer
// ---------------------------------------------------------------------------------------------

fn apache() -> H2Persona {
    persona(include_str!(
        "../../../profiles/h2/apache-httpd/2.4.72/persona.yaml"
    ))
}

/// Answers every request with the same `len` bytes.
fn serving(len: usize) -> std::sync::Arc<TestHandler> {
    let body = Bytes::from(vec![b'x'; len]);
    TestHandler::new(move |_| ResponsePlan::Respond(Response::new(200).body(body.clone())))
}

/// The client preface with stream and connection windows that never close.
fn wide_preface() -> BytesMut {
    let widest = i32::MAX as u32;
    let mut b = preface(widest);
    b.extend_from_slice(&raw(
        kind::WINDOW_UPDATE,
        0,
        0,
        &(widest - 65_535).to_be_bytes(),
    ));
    b
}

/// `requests` GETs of `/`, to be sent in one write.
fn gets(c: &mut RawClient, requests: u32) -> BytesMut {
    let mut b = BytesMut::new();
    for i in 0..requests {
        let block = c.block(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "decoy.test"),
            (":path", "/"),
        ]);
        frame::encode_header_block(&mut b, 1 + 2 * i, &block, true, 16_384);
    }
    b
}

/// The engine on one end of a pipe that takes `pipe` bytes before a write waits.
fn start_over(
    persona: H2Persona,
    handler: std::sync::Arc<TestHandler>,
    pipe: usize,
) -> (RawClient, tokio::task::JoinHandle<rsh_http2::H2Summary>) {
    let (client, server) = tokio::io::duplex(pipe);
    let task = tokio::spawn(async move {
        rsh_http2::serve_connection(
            server,
            over_tls(),
            std::sync::Arc::new(persona),
            handler,
            test_env(),
        )
        .await
        .expect("valid persona")
    });
    (RawClient::new(client), task)
}

/// What a client that opens wide windows and reads nothing makes the engine hold does not
/// grow with the number of requests times the size of the responses.
#[tokio::test(start_paused = true)]
async fn responses_are_not_all_gathered_before_they_are_written() {
    // nginx refuses what is over its limit; Apache closes, so it gets its limit of streams.
    for (p, count) in [(nginx_1283(), 250), (apache(), 100)] {
        let h = serving(1_000_000);
        let (mut c, task) = start_over(p, h, 1 << 16);
        c.send(&wide_preface()).await;
        let requests = gets(&mut c, count);
        c.send(&requests).await;
        let s = task.await.expect("join");
        assert_eq!(s.close, CloseReason::WriteTimeout);
        assert!(
            s.peak_buffered_bytes < 256 << 10,
            "{} bytes held",
            s.peak_buffered_bytes
        );
    }
}

/// Stream ids of the responses and of the refusals, up to the last end of a stream.
async fn burst(body: usize) -> (usize, usize) {
    let (mut c, task) = start_over(nginx_1283(), serving(body), 1 << 16);
    c.send(&wide_preface()).await;
    let requests = gets(&mut c, 200);
    c.send(&requests).await;
    let (mut served, mut refused) = (0, 0);
    while served + refused < 200 {
        let f = c.frame().await.expect("a response for every request");
        match f.decode() {
            Frame::Data { .. } if f.header.flags & flags::END_STREAM != 0 => served += 1,
            Frame::RstStream { code, .. } => {
                assert_eq!(code, ErrorCode::REFUSED_STREAM);
                refused += 1;
            }
            Frame::Goaway { code, .. } => panic!("GOAWAY {code}"),
            _ => {}
        }
    }
    drop(c);
    task.await.expect("join");
    (served, refused)
}

/// Responses that do not fit the output keep their streams open, so a burst above the
/// concurrent-stream limit is served as nginx serves it: of 200 requests for 40 000 bytes
/// nginx 1.28.3 and 1.30.9 answered 130 to 143 and refused the others; of 200 for a small
/// page, all or nearly all.
#[tokio::test]
async fn a_burst_of_large_responses_is_refused_above_the_concurrency_limit() {
    let (served, refused) = burst(40_000).await;
    assert!((128..=143).contains(&served), "{served} served");
    assert_eq!(served + refused, 200);
    assert_eq!(burst(100).await, (200, 0));
}

/// Reads a download of `body` bytes over a slow path and, once it is under way, sends
/// `frames` and a PING. Returns the DATA bytes that came between that and the PING ACK, and
/// whether the response had ended by then.
async fn during_a_download(p: H2Persona, frames: &[u8]) -> (usize, bool) {
    let (mut c, task) = start_over(p, serving(4_000_000), 1 << 16);
    c.send(&wide_preface()).await;
    let request = gets(&mut c, 1);
    c.send(&request).await;
    let mut before = 0;
    while before < 200_000 {
        let f = c.frame().await.expect("a download");
        if f.header.kind == kind::DATA {
            before += f.payload.len();
        }
    }
    let mut b = frames.to_vec();
    b.extend_from_slice(&PING);
    c.send(&b).await;
    let (mut after, mut ended) = (0, false);
    loop {
        let f = c.frame().await.expect("a PING ACK");
        match f.header.kind {
            kind::DATA => {
                after += f.payload.len();
                ended |= f.header.flags & flags::END_STREAM != 0;
            }
            kind::PING => break,
            _ => {}
        }
    }
    // Nothing of a cancelled response follows what was already gathered.
    if !frames.is_empty() {
        let rest = ping(&mut c).await;
        assert!(rest.iter().all(|f| f.header.kind != kind::DATA) || ended);
    }
    drop(c);
    task.await.expect("join");
    (after, ended)
}

/// nginx reads while it writes: during a download a PING is answered and RST_STREAM stops
/// it. Apache httpd writes what the windows allow before it reads.
#[tokio::test]
async fn a_ping_and_a_cancel_during_a_download_are_heard_as_the_persona_says() {
    let cancel = raw(kind::RST_STREAM, 0, 1, &[0, 0, 0, 8]);
    for frames in [&[][..], &cancel[..]] {
        let p = nginx_1283();
        assert!(p.data.read_while_writing);
        let (after, ended) = during_a_download(p, frames).await;
        assert!(!ended && after < 512 << 10, "{after} bytes, ended {ended}");

        let p = apache();
        assert!(!p.data.read_while_writing);
        let (after, ended) = during_a_download(p, frames).await;
        assert!(ended && after > 3_000_000, "{after} bytes, ended {ended}");
    }
}

/// Where the output is cut changes no byte of what is sent, nor the order of the frames of
/// responses written in turns.
#[tokio::test]
async fn the_frames_are_the_same_wherever_the_output_is_cut() {
    for p in [alpha(), nginx_1283()] {
        let mut uncut = None;
        for limit in [u32::MAX, 1, 100, 16_384, 40_000, 100_000] {
            let mut p = p.clone();
            p.limits.max_output_buffer_bytes = limit;
            let (mut c, task) = start_over(p, serving(50_000), 1 << 16);
            c.send(&wide_preface()).await;
            let requests = gets(&mut c, 4);
            c.send(&requests).await;
            let (mut frames, mut ended) = (Vec::new(), 0);
            while ended < 4 {
                let f = c.frame().await.expect("four responses");
                // The `date` of the response headers is the only thing that may differ.
                if matches!(f.header.kind, kind::DATA | kind::HEADERS) {
                    ended += u32::from(f.header.flags & flags::END_STREAM != 0);
                    frames.push((f.header.kind, f.header.flags, f.header.stream_id));
                    frames.push((0, 0, f.header.length));
                }
            }
            drop(c);
            task.await.expect("join");
            let uncut = uncut.get_or_insert_with(|| frames.clone());
            assert_eq!(&frames, uncut, "limit {limit}");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Streamed bodies of tiny parts
// ---------------------------------------------------------------------------------------------

/// Reads a streamed body only when told to; keeps the parts and the trailers.
#[derive(Default)]
struct Late {
    go: tokio::sync::Notify,
    parts: std::sync::Mutex<Vec<Bytes>>,
    trailers: std::sync::Mutex<usize>,
}

impl H2Handler for Late {
    fn handle<'a>(&'a self, _: &'a ConnInfo, _: H2Request) -> BoxFuture<'a, ResponsePlan> {
        Box::pin(async { ResponsePlan::Respond(Response::new(500)) })
    }

    fn stream_request(&self, _: &ConnInfo, _: &H2Request) -> bool {
        true
    }

    fn handle_stream<'a>(
        &'a self,
        _: &'a ConnInfo,
        mut stream: StreamingRequest,
    ) -> BoxFuture<'a, ResponsePlan> {
        Box::pin(async move {
            self.go.notified().await;
            while let Some(chunk) = stream.body.next().await {
                match chunk {
                    BodyChunk::Data(d) => self.parts.lock().expect("lock").push(d),
                    BodyChunk::Trailers(t) => *self.trailers.lock().expect("lock") = t.len(),
                    BodyChunk::End => break,
                }
            }
            ResponsePlan::Respond(Response::new(200))
        })
    }
}

/// A body sent a byte at a time to a handler that is slow to read does not wait for it a
/// part each: what queues up is bounded by the bytes, not by the number of frames.
#[tokio::test]
async fn tiny_parts_of_a_streamed_body_are_joined_while_they_wait() {
    for trailers in [false, true] {
        let h = std::sync::Arc::new(Late::default());
        let (client, server) = tokio::io::duplex(1 << 20);
        let handler = h.clone();
        let task = tokio::spawn(async move {
            rsh_http2::serve_connection(
                server,
                ConnInfo::for_test(),
                std::sync::Arc::new(alpha()),
                handler,
                test_env(),
            )
            .await
            .expect("valid persona")
        });
        let mut c = RawClient::new(client);
        c.handshake().await;
        let block = c.block(&[(":method", "POST"), (":scheme", "http"), (":path", "/")]);
        let mut b = BytesMut::new();
        frame::encode_header_block(&mut b, 1, &block, false, 16_384);
        let sent: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        for byte in &sent {
            b.extend_from_slice(&raw(kind::DATA, 0, 1, &[*byte]));
        }
        if trailers {
            let block = c.block(&[("x-check", "1")]);
            frame::encode_header_block(&mut b, 1, &block, true, 16_384);
        } else {
            b.extend_from_slice(&end_stream(1));
        }
        c.send(&b).await;
        ping(&mut c).await;
        h.go.notify_one();
        c.frames_until(|f| {
            f.header.kind == kind::HEADERS && f.header.flags & flags::END_STREAM != 0
        })
        .await;
        drop(c);
        task.await.expect("join");
        let parts = h.parts.lock().expect("lock");
        assert!(parts.len() <= 33, "{} parts", parts.len());
        assert_eq!(parts.concat(), sent);
        assert_eq!(*h.trailers.lock().expect("lock"), usize::from(trailers));
    }
}
