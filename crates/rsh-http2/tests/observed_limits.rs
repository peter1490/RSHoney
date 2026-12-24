//! Behaviours that persona fields switch on because captured servers show them: a bound on
//! new streams per batch of input, an idle time that input does not restart, a client GOAWAY
//! during a response, field-name bytes beyond the token characters, trailers, and the order
//! of the preface. The captured personas are replayed in `captured.rs`; these tests pin
//! each mechanism on its own, with a fixture persona.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use common::*;
use proptest::prelude::*;
use rsh_base::{BoxFuture, ConnInfo};
use rsh_http2::frame::{self, Frame, FrameHeader, PREFACE, SettingEntry, SettingId, flags, kind};
use rsh_http2::{
    ByteSet, ErrorCode, H2Handler, H2Persona, H2Request, H2Summary, Reaction, Response,
    ResponsePlan, Violation, serve_connection,
};
use tokio::task::JoinHandle;
use tokio::time::Instant;

fn raw_frame(kind: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut b = BytesMut::new();
    FrameHeader {
        length: u32::try_from(payload.len()).expect("small"),
        kind,
        flags,
        stream_id: sid,
        reserved: false,
    }
    .encode(&mut b);
    b.put_slice(payload);
    b.to_vec()
}

fn goaway_of(frames: &[RawFrame]) -> Option<(u32, ErrorCode)> {
    frames.iter().find_map(|f| match f.decode() {
        Frame::Goaway {
            last_stream_id,
            code,
            ..
        } => Some((last_stream_id, code)),
        _ => None,
    })
}

/// A request header block in which every field is a literal without indexing: a name and a
/// value given as they are, so that empty and odd bytes go out unchanged.
fn literal_block(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut b = Vec::new();
    for (name, value) in fields {
        b.push(0x00);
        b.push(u8::try_from(name.len()).expect("short name"));
        b.extend_from_slice(name);
        b.push(u8::try_from(value.len()).expect("short value"));
        b.extend_from_slice(value);
    }
    b
}

fn request<'a>(method: &'a [u8], more: &[(&'a [u8], &'a [u8])]) -> Vec<(&'a [u8], &'a [u8])> {
    let mut f: Vec<(&[u8], &[u8])> = vec![
        (b":method", method),
        (b":scheme", b"https"),
        (b":authority", b"decoy.test"),
        (b":path", b"/"),
    ];
    f.extend_from_slice(more);
    f
}

fn headers(sid: u32, block: &[u8], end: bool) -> Vec<u8> {
    let mut f = flags::END_HEADERS;
    if end {
        f |= flags::END_STREAM;
    }
    raw_frame(kind::HEADERS, f, sid, block)
}

fn get(sid: u32) -> Vec<u8> {
    headers(sid, &literal_block(&request(b"GET", &[])), true)
}

fn cancel(sid: u32) -> Vec<u8> {
    let mut b = BytesMut::new();
    frame::encode_rst_stream(&mut b, sid, ErrorCode::CANCEL);
    b.to_vec()
}

fn status_of(c: &mut RawClient, f: &RawFrame) -> String {
    let fields = decode_fields(&mut c.decoder, &f.payload);
    fields.first().map(|x| x.1.clone()).unwrap_or_default()
}

/// Frames until the response on `sid` ended, was reset, or the connection ended.
async fn response(c: &mut RawClient, sid: u32) -> Vec<RawFrame> {
    c.frames_until(|f| {
        f.header.kind == kind::GOAWAY
            || (f.header.stream_id == sid
                && (f.header.kind == kind::RST_STREAM
                    || (matches!(f.header.kind, kind::HEADERS | kind::DATA)
                        && f.header.flags & flags::END_STREAM != 0)))
    })
    .await
}

/// alpha with room for many open streams and no rate of cancellations.
fn batched(per_batch: u32) -> H2Persona {
    let mut p = alpha();
    p.limits.max_concurrent_streams = 100;
    p.limits.rapid_reset = None;
    p.limits.max_new_streams_per_batch = Some(per_batch);
    p.limits.reset_flood = rsh_http2::persona::RateLimit {
        max: 10_000,
        window_ms: 1000,
    };
    p.errors.reactions.insert(
        Violation::NewStreamsExceeded,
        Reaction::RstStream {
            code: ErrorCode::REFUSED_STREAM,
        },
    );
    p
}

#[tokio::test]
async fn new_streams_are_bounded_per_batch_of_input_not_per_time() {
    let (mut c, task) = start(batched(4), TestHandler::hello());
    c.handshake().await;
    // One write of six requests, each cancelled: four are taken.
    let burst = |first: u32| -> Vec<u8> {
        (0..6)
            .flat_map(|i| {
                let sid = first + 2 * i;
                [get(sid), cancel(sid)].concat()
            })
            .collect()
    };
    for (round, first) in [1u32, 13, 25].into_iter().enumerate() {
        let mut bytes = burst(first);
        bytes.extend(raw_frame(
            kind::PING,
            0,
            0,
            &[u8::try_from(round).unwrap(); 8],
        ));
        c.send(&bytes).await;
        let frames = c.frames_until(|f| f.header.kind == kind::PING).await;
        let refused: Vec<u32> = frames
            .iter()
            .filter_map(|f| match f.decode() {
                Frame::RstStream { stream_id, code } if code == ErrorCode::REFUSED_STREAM => {
                    Some(stream_id)
                }
                _ => None,
            })
            .collect();
        assert_eq!(refused, [first + 8, first + 10], "round {round}");
        assert!(goaway_of(&frames).is_none(), "round {round}");
    }
    drop(c);
    task.await.expect("join");
}

#[tokio::test]
async fn cancellations_one_at_a_time_are_not_counted_without_a_rate() {
    let (mut c, task) = start(batched(4), TestHandler::hello());
    c.handshake().await;
    for i in 0..300u32 {
        let sid = 1 + 2 * i;
        c.send(&get(sid)).await;
        let frames = response(&mut c, sid).await;
        assert!(goaway_of(&frames).is_none(), "request {i}");
        assert!(
            frames.iter().any(|f| f.header.kind == kind::HEADERS),
            "request {i} was not answered"
        );
        c.send(&cancel(sid)).await;
    }
    drop(c);
    let s = task.await.expect("join");
    assert_eq!(s.client_resets, 300);
}

/// Sends PING every four seconds until the server ends the connection; the seconds it took,
/// or `None` if it was still open after forty.
async fn ping_until_closed(resets: bool) -> Option<u64> {
    let mut p = alpha();
    p.timeouts.idle_ms = 10_000;
    p.timeouts.idle_resets_on_input = resets;
    let (mut c, task) = start(p, TestHandler::hello());
    c.handshake().await;
    let started = Instant::now();
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_secs(4)).await;
        if task.is_finished() {
            break;
        }
        c.send(&raw_frame(kind::PING, 0, 0, b"keepaliv")).await;
    }
    let ended = task.is_finished().then(|| started.elapsed().as_secs());
    drop(c);
    task.await.expect("join");
    ended
}

#[tokio::test(start_paused = true)]
async fn pings_restart_the_idle_time_only_where_the_persona_says_so() {
    assert_eq!(ping_until_closed(true).await, None);
    let ended = ping_until_closed(false)
        .await
        .expect("closed despite PINGs");
    assert!(ended <= 12, "closed after {ended} s");
}

#[tokio::test(start_paused = true)]
async fn a_client_goaway_during_a_response_lets_it_finish() {
    let mut p = alpha();
    p.goaway.on_client_goaway = rsh_http2::persona::ClientGoawayReaction::ReplyWhenIdle {
        code: ErrorCode::NO_ERROR,
        debug: String::new(),
    };
    let body =
        TestHandler::new(|_| ResponsePlan::Respond(Response::new(200).body(vec![b'x'; 100])));
    let (mut c, task) = start(p, body);
    // A client window of ten bytes holds the response back.
    let mut b = BytesMut::from(&PREFACE[..]);
    frame::encode_settings(
        &mut b,
        false,
        &[SettingEntry {
            id: SettingId::INITIAL_WINDOW_SIZE,
            value: 10,
        }],
    );
    b.extend_from_slice(&get(1));
    c.send(&b).await;
    c.frames_until(|f| f.header.kind == kind::DATA).await;
    let mut g = BytesMut::new();
    frame::encode_goaway(&mut g, 0, ErrorCode::NO_ERROR, b"", 16_384);
    c.send(&g).await;
    c.send(&raw_frame(
        kind::WINDOW_UPDATE,
        0,
        1,
        &1_000u32.to_be_bytes(),
    ))
    .await;
    let frames = c.frames_until_close().await;
    let sent: usize = frames
        .iter()
        .filter(|f| f.header.kind == kind::DATA && f.header.stream_id == 1)
        .map(|f| f.payload.len())
        .sum();
    assert_eq!(sent, 90, "the rest of the body");
    assert_eq!(goaway_of(&frames), Some((1, ErrorCode::NO_ERROR)));
    assert_eq!(
        frames.last().map(|f| f.header.kind),
        Some(kind::GOAWAY),
        "GOAWAY follows the response"
    );
    task.await.expect("join");
}

async fn status_for_name(persona: H2Persona, name: &[u8]) -> (String, Vec<H2Request>) {
    let handler = TestHandler::hello();
    let (mut c, task) = start(persona, handler.clone());
    c.handshake().await;
    let block = literal_block(&request(b"GET", &[(name, b"1")]));
    c.send(&headers(1, &block, true)).await;
    let frames = response(&mut c, 1).await;
    let status = match frames.iter().find(|f| f.header.kind == kind::HEADERS) {
        Some(f) => status_of(&mut c, f),
        None => String::new(),
    };
    drop(c);
    task.await.expect("join");
    (status, handler.requests())
}

#[tokio::test]
async fn field_name_bytes_beyond_the_token_characters_follow_the_persona() {
    let mut p = alpha();
    p.errors.reactions.insert(
        Violation::InvalidHeaderName,
        Reaction::Respond {
            status: 400,
            headers: Vec::new(),
            body: String::new(),
            goaway_on_later_literal_names: None,
        },
    );
    // Without a set, only token characters.
    let (status, _) = status_for_name(p.clone(), b"a(b").await;
    assert_eq!(status, "400");
    p.request_checks.name_bytes = Some(b"ab-x(\xff".iter().copied().collect::<ByteSet>());
    for name in [&b"a(b"[..], b"x\xff", b"a-b"] {
        let (status, requests) = status_for_name(p.clone(), name).await;
        assert_eq!(status, "200", "{name:?}");
        assert!(
            requests[0].fields.iter().any(|f| f.name.as_ref() == name),
            "{name:?} is delivered as sent"
        );
    }
    for name in [&b"a b"[..], b"a:b", b"a/b"] {
        let (status, requests) = status_for_name(p.clone(), name).await;
        assert_eq!(status, "400", "{name:?}");
        assert!(requests.is_empty());
    }
}

/// A POST with a body and a second header block that ends the stream.
async fn post_with_trailers(persona: H2Persona) -> (Option<(u32, ErrorCode)>, usize) {
    let handler = TestHandler::hello();
    let (mut c, task) = start(persona, handler.clone());
    c.handshake().await;
    let block = literal_block(&request(b"POST", &[(b"content-length", b"3")]));
    let mut bytes = headers(1, &block, false);
    bytes.extend(raw_frame(kind::DATA, 0, 1, b"abc"));
    bytes.extend(headers(1, &literal_block(&[(b"x-sum", b"1")]), true));
    c.send(&bytes).await;
    let frames = response(&mut c, 1).await;
    drop(c);
    task.await.expect("join");
    (goaway_of(&frames), handler.requests().len())
}

#[tokio::test]
async fn trailers_end_the_connection_only_where_listed() {
    let mut p = alpha();
    assert_eq!(post_with_trailers(p.clone()).await, (None, 1));
    p.errors.reactions.insert(
        Violation::RequestTrailers,
        Reaction::Goaway {
            code: ErrorCode::PROTOCOL_ERROR,
            debug: String::new(),
            followed_by: None,
        },
    );
    let (goaway, delivered) = post_with_trailers(p).await;
    assert_eq!(goaway.map(|g| g.1), Some(ErrorCode::PROTOCOL_ERROR));
    assert_eq!(delivered, 0);
}

#[tokio::test]
async fn an_empty_pseudo_header_ends_the_connection_only_before_a_new_literal_name() {
    let mut p = alpha();
    p.errors.reactions.insert(
        Violation::EmptyPseudoHeader,
        Reaction::Respond {
            status: 400,
            headers: Vec::new(),
            body: "bad".into(),
            goaway_on_later_literal_names: Some(ErrorCode::PROTOCOL_ERROR),
        },
    );
    // (the block, whether a GOAWAY follows)
    let later = literal_block(&request(b"", &[]));
    // The same request with a name from the static table after the empty value.
    let indexed: Vec<u8> = [
        // :method "" (static name 2), :scheme https, :path /, :authority
        &[0x02, 0x00, 0x87, 0x84, 0x01, 0x0a][..],
        b"decoy.test",
    ]
    .concat();
    for (block, goaway) in [(later, true), (indexed, false)] {
        let handler = TestHandler::hello();
        let (mut c, task) = start(p.clone(), handler.clone());
        c.handshake().await;
        c.send(&headers(1, &block, true)).await;
        let mut frames = response(&mut c, 1).await;
        c.send(&raw_frame(kind::PING, 0, 0, b"alive???")).await;
        frames.extend(
            c.frames_until(|f| matches!(f.header.kind, kind::PING | kind::GOAWAY))
                .await,
        );
        let head = frames
            .iter()
            .find(|f| f.header.kind == kind::HEADERS)
            .expect("response")
            .clone();
        assert_eq!(status_of(&mut c, &head), "400");
        assert_eq!(goaway_of(&frames).is_some(), goaway);
        assert!(handler.requests().is_empty());
        drop(c);
        task.await.expect("join");
    }
}

/// Frames for `bytes` sent after the preface and empty SETTINGS were left out.
async fn after_preface(persona: H2Persona, first: &[u8]) -> Vec<RawFrame> {
    let (mut c, task) = start(persona, TestHandler::hello());
    let mut b = PREFACE.to_vec();
    b.extend_from_slice(first);
    c.send(&b).await;
    let frames = response(&mut c, 1).await;
    drop(c);
    task.await.expect("join");
    frames
}

#[tokio::test]
async fn a_settings_ack_first_and_an_empty_headers_fragment_are_refused_only_where_listed() {
    let ack = raw_frame(kind::SETTINGS, flags::ACK, 0, &[]);
    let block = literal_block(&request(b"GET", &[]));
    let ack_first = [ack, raw_frame(kind::SETTINGS, 0, 0, &[]), get(1)].concat();
    let empty_fragment = [
        raw_frame(kind::SETTINGS, 0, 0, &[]),
        raw_frame(kind::HEADERS, flags::END_STREAM, 1, &[]),
        raw_frame(kind::CONTINUATION, flags::END_HEADERS, 1, &block),
    ]
    .concat();
    for (violation, code, bytes) in [
        (
            Violation::SettingsAckFirst,
            ErrorCode::PROTOCOL_ERROR,
            ack_first,
        ),
        (
            Violation::EmptyHeadersFragment,
            ErrorCode::FRAME_SIZE_ERROR,
            empty_fragment,
        ),
    ] {
        let mut p = alpha();
        let served = after_preface(p.clone(), &bytes).await;
        assert!(goaway_of(&served).is_none(), "{violation:?} unlisted");
        assert!(served.iter().any(|f| f.header.kind == kind::HEADERS));
        p.errors.reactions.insert(
            violation,
            Reaction::Goaway {
                code,
                debug: String::new(),
                followed_by: None,
            },
        );
        let refused = after_preface(p, &bytes).await;
        assert_eq!(
            goaway_of(&refused).map(|g| g.1),
            Some(code),
            "{violation:?}"
        );
    }
}

/// Waits for a release before it reads the body, then answers with its length.
struct ReadLater {
    release: tokio::sync::Notify,
}

impl H2Handler for ReadLater {
    fn handle<'a>(&'a self, _: &'a ConnInfo, _: H2Request) -> BoxFuture<'a, ResponsePlan> {
        Box::pin(async { ResponsePlan::NoResponse })
    }

    fn handle_stream<'a>(
        &'a self,
        _: &'a ConnInfo,
        stream: rsh_http2::StreamingRequest,
    ) -> BoxFuture<'a, ResponsePlan> {
        Box::pin(async move {
            self.release.notified().await;
            let body = stream.body.collect(1 << 20).await;
            ResponsePlan::Respond(Response::new(200).body(body.data.len().to_string()))
        })
    }

    fn stream_request(&self, _: &ConnInfo, _: &H2Request) -> bool {
        true
    }
}

fn start_read_later(persona: H2Persona) -> (RawClient, Arc<ReadLater>, JoinHandle<H2Summary>) {
    let (client, server) = tokio::io::duplex(1 << 20);
    let handler = Arc::new(ReadLater {
        release: tokio::sync::Notify::new(),
    });
    let h = handler.clone();
    let task = tokio::spawn(async move {
        serve_connection(
            server,
            ConnInfo::for_test(),
            Arc::new(persona),
            h,
            test_env(),
        )
        .await
        .expect("valid persona")
    });
    (RawClient::new(client), handler, task)
}

#[tokio::test]
async fn maximum_on_read_opens_the_stream_window_when_the_body_is_read() {
    let mut p = alpha();
    p.flow_control.stream = rsh_http2::persona::WindowUpdatePolicy::MaximumOnRead;
    let initial = p
        .preface
        .settings
        .iter()
        .find(|s| s.id == SettingId::INITIAL_WINDOW_SIZE)
        .map_or(65_535, |s| s.value);
    let (mut c, handler, task) = start_read_later(p);
    c.handshake().await;
    let block = literal_block(&request(b"POST", &[(b"content-length", b"6")]));
    let mut bytes = headers(1, &block, false);
    bytes.extend(raw_frame(kind::DATA, 0, 1, b"abc"));
    bytes.extend(raw_frame(kind::PING, 0, 0, b"unread??"));
    c.send(&bytes).await;
    let stream_updates = |frames: &[RawFrame]| -> Vec<u32> {
        frames
            .iter()
            .filter_map(|f| match f.decode() {
                Frame::WindowUpdate {
                    stream_id: 1,
                    increment,
                } => Some(increment),
                _ => None,
            })
            .collect()
    };
    let unread = c.frames_until(|f| f.header.kind == kind::PING).await;
    assert_eq!(
        stream_updates(&unread),
        [0u32; 0],
        "nothing before the read"
    );
    handler.release.notify_one();
    let opened = c
        .frames_until(|f| f.header.kind == kind::WINDOW_UPDATE && f.header.stream_id == 1)
        .await;
    assert_eq!(stream_updates(&opened), [(1u32 << 31) - 1 - initial]);
    c.send(&raw_frame(kind::DATA, flags::END_STREAM, 1, b"def"))
        .await;
    let read = response(&mut c, 1).await;
    assert_eq!(stream_updates(&read), [0u32; 0], "one update only");
    assert_eq!(read.last().map(|f| f.payload.as_ref()), Some(&b"6"[..]));
    drop(c);
    task.await.expect("join");
}

#[tokio::test]
async fn maximum_on_read_leaves_a_small_buffered_upload_alone() {
    let mut p = alpha();
    p.flow_control.stream = rsh_http2::persona::WindowUpdatePolicy::MaximumOnRead;
    p.limits.max_request_body_bytes = 1 << 20;
    let initial = p
        .preface
        .settings
        .iter()
        .find(|s| s.id == SettingId::INITIAL_WINDOW_SIZE)
        .map_or(65_535, |s| s.value);
    for (chunks, updates) in [(1usize, vec![]), (3, vec![(1u32 << 31) - 1 - initial])] {
        let (mut c, task) = start(p.clone(), TestHandler::hello());
        c.handshake().await;
        let total = chunks * 16_000 + 1;
        let length = total.to_string();
        let block = literal_block(&request(b"POST", &[(b"content-length", length.as_bytes())]));
        c.send(&headers(1, &block, false)).await;
        for _ in 0..chunks {
            c.send(&raw_frame(kind::DATA, 0, 1, &[b'x'; 16_000])).await;
        }
        c.send(&raw_frame(kind::DATA, flags::END_STREAM, 1, b"y"))
            .await;
        let frames = response(&mut c, 1).await;
        let got: Vec<u32> = frames
            .iter()
            .filter_map(|f| match f.decode() {
                Frame::WindowUpdate {
                    stream_id: 1,
                    increment,
                } => Some(increment),
                _ => None,
            })
            .collect();
        assert_eq!(got, updates, "{total} bytes");
        drop(c);
        task.await.expect("join");
    }
}

proptest! {
    /// Any list of texts loads as a byte set or is refused, without a panic, and a set
    /// survives being written and read again.
    #[test]
    fn byte_sets_load_or_fail_cleanly(list in proptest::collection::vec(".{0,8}", 0..8)) {
        let _ = ByteSet::try_from(list);
    }

    #[test]
    fn byte_sets_round_trip(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let set: ByteSet = bytes.iter().copied().collect();
        let text: Vec<String> = set.into();
        let again = ByteSet::try_from(text).expect("own form");
        for b in 0..=u8::MAX {
            prop_assert_eq!(again.contains(b), bytes.contains(&b));
        }
    }
}
