//! Abuse the limits exist for: HPACK bombs, a window that never opens, frame floods; and
//! h2c by Upgrade where the persona does not offer it.

mod common;

use bytes::{BufMut, Bytes, BytesMut};
use common::*;
use rsh_base::{ConnInfo, TlsSummary};
use rsh_http2::frame::{self, Frame, FrameHeader, SettingEntry, SettingId, flags, kind};
use rsh_http2::{
    ClientGoawayReaction, CloseReason, EntryMode, ErrorCode, H2Event, H2Persona, PriorityMode,
    Reaction, Response, ResponsePlan, Violation,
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
