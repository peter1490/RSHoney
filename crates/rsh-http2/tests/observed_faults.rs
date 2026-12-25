//! Behaviours that persona fields switch on because captured servers show them when something
//! is wrong: what of the queued output survives a connection error, how a connection is
//! closed while a response waits, the forms of CONNECT, fields a request may hold once,
//! input that arrives slowly. The captured personas are replayed in `captured.rs`; these
//! tests pin each mechanism on its own, with a fixture persona.

mod common;

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use common::*;
use proptest::prelude::*;
use rsh_base::{BoxFuture, ConnInfo, TestEnv};
use rsh_http2::frame::{self, Frame, FrameHeader, PREFACE, SettingEntry, SettingId, flags, kind};
use rsh_http2::persona::ClientGoawayReaction;
use rsh_http2::{
    ErrorCode, H2Handler, H2Persona, H2Request, H2Summary, LastStreamPolicy, Reaction, Response,
    ResponsePlan, Violation, serve_connection,
};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::task::JoinHandle;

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

/// A PING of three bytes: a connection error under every persona.
fn bad_ping() -> Vec<u8> {
    raw_frame(kind::PING, 0, 0, b"abc")
}

/// A request header block of literals without indexing.
fn literal_block(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut b = Vec::new();
    for (name, value) in fields {
        b.push(0x00);
        b.push(u8::try_from(name.len()).expect("short name"));
        b.extend_from_slice(name.as_bytes());
        b.push(u8::try_from(value.len()).expect("short value"));
        b.extend_from_slice(value.as_bytes());
    }
    b
}

fn headers(sid: u32, fields: &[(&str, &str)]) -> Vec<u8> {
    raw_frame(
        kind::HEADERS,
        flags::END_HEADERS | flags::END_STREAM,
        sid,
        &literal_block(fields),
    )
}

const GET: [(&str, &str); 4] = [
    (":method", "GET"),
    (":scheme", "http"),
    (":authority", "decoy.test"),
    (":path", "/"),
];

fn get_with(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    GET.iter().chain(extra).copied().collect()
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

fn rst_of(frames: &[RawFrame], sid: u32) -> Option<ErrorCode> {
    frames.iter().find_map(|f| match f.decode() {
        Frame::RstStream { stream_id, code } if stream_id == sid => Some(code),
        _ => None,
    })
}

fn status_of(c: &mut RawClient, frames: &[RawFrame]) -> Option<(u32, Vec<(String, String)>)> {
    let f = frames.iter().find(|f| f.header.kind == kind::HEADERS)?;
    let fields = decode_fields(&mut c.decoder, &f.payload);
    Some((f.header.stream_id, fields))
}

fn field<'a>(fields: &'a [(String, String)], name: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

fn body_of(frames: &[RawFrame], sid: u32) -> Vec<u8> {
    frames
        .iter()
        .filter(|f| f.header.kind == kind::DATA && f.header.stream_id == sid)
        .flat_map(|f| f.payload.to_vec())
        .collect()
}

fn ended(sid: u32) -> impl Fn(&RawFrame) -> bool {
    move |f: &RawFrame| f.header.stream_id == sid && f.header.flags & flags::END_STREAM != 0
}

fn persona_with(change: impl FnOnce(&mut H2Persona)) -> H2Persona {
    let mut p = alpha();
    change(&mut p);
    p.validate().expect("a valid persona");
    p
}

/// The preface and SETTINGS with no window for a response body.
async fn handshake_without_window(c: &mut RawClient) {
    let mut b = BytesMut::from(&PREFACE[..]);
    frame::encode_settings(
        &mut b,
        false,
        &[SettingEntry {
            id: SettingId::INITIAL_WINDOW_SIZE,
            value: 0,
        }],
    );
    c.send(&b).await;
}

/// Frames until the server acknowledged the client's SETTINGS.
async fn settled(c: &mut RawClient) {
    c.frames_until(|f| f.header.kind == kind::SETTINGS && f.header.flags & flags::ACK != 0)
        .await;
}

#[derive(Default)]
struct Wire {
    /// Lengths of the writes the engine made.
    writes: Mutex<Vec<Vec<u8>>>,
    /// Whether the engine shut the transport down.
    shut_down: Mutex<bool>,
}

/// The server end of a duplex that notes each write and the shutdown.
struct Noted {
    inner: DuplexStream,
    wire: Arc<Wire>,
}

impl AsyncRead for Noted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Noted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let out = Pin::new(&mut self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = out {
            let written = data.get(..n).unwrap_or_default().to_vec();
            self.wire.writes.lock().expect("lock").push(written);
        }
        out
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        *self.wire.shut_down.lock().expect("lock") = true;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn start_noted(
    persona: H2Persona,
    handler: Arc<TestHandler>,
) -> (RawClient, Arc<Wire>, JoinHandle<H2Summary>) {
    let (client, server) = tokio::io::duplex(1 << 20);
    let wire = Arc::new(Wire::default());
    let io = Noted {
        inner: server,
        wire: wire.clone(),
    };
    let task = tokio::spawn(async move {
        serve_connection(
            io,
            ConnInfo::for_test(),
            Arc::new(persona),
            handler,
            Arc::new(TestEnv::default()),
        )
        .await
        .expect("valid persona")
    });
    (RawClient::new(client), wire, task)
}

/// The frame types of one write.
fn kinds_in(mut write: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(h) = FrameHeader::parse(write) {
        out.push(h.kind);
        let next = frame::FRAME_HEADER_LEN + h.length as usize;
        write = write.get(next..).unwrap_or_default();
    }
    out
}

#[tokio::test]
async fn a_connection_error_drops_the_queued_frames_where_the_persona_says_so() {
    for discard in [false, true] {
        let p = persona_with(|p| p.errors.discard_queued_frames = discard);
        // In one write with the preface and SETTINGS: no acknowledgement survives.
        let (mut c, task) = start(p.clone(), TestHandler::hello());
        let mut b = BytesMut::from(&PREFACE[..]);
        frame::encode_settings(&mut b, false, &[]);
        b.put_slice(&bad_ping());
        c.send(&b).await;
        let frames = c.frames_until_close().await;
        let acked = frames
            .iter()
            .any(|f| f.header.kind == kind::SETTINGS && f.header.flags & flags::ACK != 0);
        assert_eq!(acked, !discard, "discard {discard}");
        // The server preface was queued first and is written either way.
        assert_eq!(frames[0].header.kind, kind::SETTINGS);
        assert!(goaway_of(&frames).is_some());
        let summary = task.await.expect("join");
        assert_eq!(summary.frames_sent, frames.len() as u64);

        // Behind a PING.
        let (mut c, task) = start(p, TestHandler::hello());
        c.handshake().await;
        settled(&mut c).await;
        let mut b = raw_frame(kind::PING, 0, 0, b"12345678");
        b.extend(bad_ping());
        c.send(&b).await;
        let frames = c.frames_until_close().await;
        let ponged = frames.iter().any(|f| f.header.kind == kind::PING);
        assert_eq!(ponged, !discard, "discard {discard}");
        assert!(goaway_of(&frames).is_some());
        task.await.expect("join");
    }
}

#[tokio::test]
async fn the_goaway_after_a_response_has_a_write_of_its_own_where_the_persona_says_so() {
    for apart in [false, true] {
        let p = persona_with(|p| {
            p.data.respond_inline = true;
            p.errors.goaway_apart_from_response = apart;
        });
        let (mut c, wire, task) = start_noted(p, TestHandler::hello());
        c.handshake().await;
        settled(&mut c).await;
        let mut b = headers(1, &GET);
        b.extend(bad_ping());
        c.send(&b).await;
        let frames = c.frames_until_close().await;
        assert!(goaway_of(&frames).is_some());
        task.await.expect("join");
        let writes = wire.writes.lock().expect("lock");
        let last = kinds_in(writes.last().expect("a write"));
        if apart {
            assert_eq!(last, [kind::GOAWAY]);
        } else {
            assert_eq!(last, [kind::HEADERS, kind::DATA, kind::GOAWAY]);
        }
    }
}

#[tokio::test]
async fn a_held_response_closes_without_shutdown_where_the_persona_says_so() {
    for abrupt in [false, true] {
        for reset_first in [false, true] {
            let p = persona_with(|p| p.errors.abrupt_close_when_held = abrupt);
            let (mut c, wire, task) = start_noted(p, TestHandler::hello());
            handshake_without_window(&mut c).await;
            settled(&mut c).await;
            c.send(&headers(1, &GET)).await;
            c.frames_until(|f| f.header.kind == kind::HEADERS).await;
            if reset_first {
                c.send(&raw_frame(kind::RST_STREAM, 0, 1, &8u32.to_be_bytes()))
                    .await;
            }
            c.send(&bad_ping()).await;
            assert!(goaway_of(&c.frames_until_close().await).is_some());
            task.await.expect("join");
            let shut = *wire.shut_down.lock().expect("lock");
            assert_eq!(shut, !abrupt, "abrupt {abrupt}, reset first {reset_first}");
        }
    }
    // Nothing held: the same persona shuts down.
    let p = persona_with(|p| p.errors.abrupt_close_when_held = true);
    let (mut c, wire, task) = start_noted(p, TestHandler::hello());
    c.handshake().await;
    c.get(1, "/").await;
    c.frames_until(ended(1)).await;
    c.send(&bad_ping()).await;
    c.frames_until_close().await;
    task.await.expect("join");
    assert!(*wire.shut_down.lock().expect("lock"));
}

#[tokio::test]
async fn headers_on_a_half_closed_stream_have_their_own_violation() {
    let p = persona_with(|p| {
        p.errors.reactions.insert(
            Violation::HeadersAfterEndStream,
            Reaction::Goaway {
                code: ErrorCode::STREAM_CLOSED,
                debug: "again".into(),
                followed_by: None,
            },
        );
    });
    let (mut c, task) = start(p, TestHandler::hello());
    handshake_without_window(&mut c).await;
    settled(&mut c).await;
    c.send(&headers(1, &GET)).await;
    c.frames_until(|f| f.header.kind == kind::HEADERS).await;
    c.send(&headers(1, &GET)).await;
    let frames = c.frames_until_close().await;
    assert_eq!(goaway_of(&frames), Some((1, ErrorCode::STREAM_CLOSED)));
    task.await.expect("join");
}

fn respond(status: u16, body: &str) -> Reaction {
    Reaction::Respond {
        status,
        headers: vec![("content-length".into(), "{body_length}".into())],
        body: body.into(),
        goaway_on_later_literal_names: None,
    }
}

/// Sends one request on stream 1 and returns the status and body, or the reset code.
async fn outcome(p: H2Persona, fields: &[(&str, &str)]) -> Result<(String, String), ErrorCode> {
    let (mut c, task) = start(p, TestHandler::hello());
    c.handshake().await;
    settled(&mut c).await;
    c.send(&headers(1, fields)).await;
    let frames = c
        .frames_until(|f| {
            f.header.stream_id == 1
                && (f.header.kind == kind::RST_STREAM || f.header.flags & flags::END_STREAM != 0)
        })
        .await;
    drop(task);
    if let Some(code) = rst_of(&frames, 1) {
        return Err(code);
    }
    let (_, response) = status_of(&mut c, &frames).expect("a response");
    let body = String::from_utf8(body_of(&frames, 1)).expect("text");
    if let Some(length) = field(&response, "content-length") {
        assert_eq!(length, body.len().to_string());
    }
    Ok((field(&response, ":status").expect("status").into(), body))
}

#[tokio::test]
async fn each_form_of_connect_has_its_reaction() {
    let p = persona_with(|p| {
        let r = &mut p.errors.reactions;
        r.insert(Violation::ConnectRequest, respond(400, "plain"));
        r.insert(
            Violation::ConnectAuthorityForm,
            respond(405, "{authority_host}|{authority_port}"),
        );
        r.insert(Violation::ConnectWithTarget, respond(421, "target"));
        r.insert(
            Violation::ConnectWithPartialTarget,
            Reaction::RstStream {
                code: ErrorCode::PROTOCOL_ERROR,
            },
        );
    });
    let method = (":method", "CONNECT");
    let authority = |a: &'static str| (":authority", a);
    let ok = |status: &str, body: &str| Ok((status.to_string(), body.to_string()));
    for (fields, expected) in [
        (
            vec![method, authority("Tunnel.Example.COM.:8443")],
            ok("405", "tunnel.example.com|8443"),
        ),
        (
            vec![method, authority("[2001:DB8::1]:8443")],
            ok("405", "2001:db8::1|8443"),
        ),
        // The port is written as a number, the host escaped, neither as sent.
        (
            vec![method, authority("<x>&.test:065")],
            ok("405", "&lt;x&gt;&amp;.test|65"),
        ),
        (
            vec![method, authority("tunnel.example")],
            ok("400", "plain"),
        ),
        (
            vec![method, authority("tunnel.example:https")],
            ok("400", "plain"),
        ),
        (
            vec![
                method,
                (":scheme", "https"),
                authority("a.test"),
                (":path", "/"),
            ],
            ok("421", "target"),
        ),
        (
            vec![method, (":scheme", "https"), authority("a.test:1")],
            Err(ErrorCode::PROTOCOL_ERROR),
        ),
        (
            vec![method, authority("a.test:1"), (":path", "/")],
            Err(ErrorCode::PROTOCOL_ERROR),
        ),
    ] {
        assert_eq!(outcome(p.clone(), &fields).await, expected, "{fields:?}");
    }
    // A persona that lists none of the forms answers every CONNECT alike.
    let plain = persona_with(|p| {
        p.errors
            .reactions
            .insert(Violation::ConnectRequest, respond(400, "plain"));
    });
    for fields in [
        vec![method, authority("a.test:1")],
        vec![
            method,
            (":scheme", "https"),
            authority("a.test"),
            (":path", "/"),
        ],
    ] {
        assert_eq!(outcome(plain.clone(), &fields).await, ok("400", "plain"));
    }
}

#[tokio::test]
async fn a_field_a_request_may_hold_once() {
    let p = persona_with(|p| {
        p.single_value_fields = vec!["host".into(), "content-range".into()];
        p.errors
            .reactions
            .insert(Violation::DuplicateSingleField, respond(400, "twice"));
    });
    let ok = |status: &str, body: &str| Ok((status.to_string(), body.to_string()));
    for (extra, expected) in [
        (vec![("host", "decoy.test")], ok("200", "hello")),
        (
            vec![("host", "decoy.test"), ("host", "decoy.test")],
            ok("400", "twice"),
        ),
        (
            vec![("content-range", "a"), ("content-range", "b")],
            ok("400", "twice"),
        ),
        (
            vec![("cookie", "a=1"), ("cookie", "b=2")],
            ok("200", "hello"),
        ),
    ] {
        assert_eq!(
            outcome(p.clone(), &get_with(&extra)).await,
            expected,
            "{extra:?}"
        );
    }
    let mut bad = alpha();
    bad.single_value_fields = vec!["Host".into()];
    assert!(bad.validate().is_err());
}

#[tokio::test]
async fn value_and_authority_checks_are_persona_driven() {
    let refuse = Reaction::RstStream {
        code: ErrorCode::PROTOCOL_ERROR,
    };
    for on in [false, true] {
        let p = persona_with(|p| {
            p.request_checks.value_no_controls = on;
            p.request_checks.authority_no_userinfo = on;
            for v in [Violation::InvalidHeaderValue, Violation::InvalidAuthority] {
                p.errors.reactions.insert(v, refuse.clone());
            }
        });
        for byte in ["\u{1}", "\u{1f}", "\u{7f}"] {
            let value: &'static str = Box::leak(format!("a{byte}b").into_boxed_str());
            let got = outcome(p.clone(), &get_with(&[("x-t", value)])).await;
            assert_eq!(got.is_err(), on, "byte {byte:?}");
        }
        // A tab and bytes above 0x7f are values either way.
        for value in ["a\tb", "a\u{80}b"] {
            assert!(
                outcome(p.clone(), &get_with(&[("x-t", value)]))
                    .await
                    .is_ok()
            );
        }
        let mut fields = GET.to_vec();
        fields[2] = (":authority", "user@decoy.test");
        assert_eq!(outcome(p.clone(), &fields).await.is_err(), on);
    }
}

#[tokio::test]
async fn an_empty_value_and_a_later_new_name_bring_a_goaway() {
    let p = persona_with(|p| {
        p.errors.reactions.insert(
            Violation::UppercaseHeaderName,
            Reaction::Respond {
                status: 400,
                headers: Vec::new(),
                body: "no".into(),
                goaway_on_later_literal_names: Some(ErrorCode::PROTOCOL_ERROR),
            },
        );
    });
    let block = |first: &[u8], value: &str| {
        let mut b = literal_block(&GET);
        b.extend_from_slice(first);
        b.push(u8::try_from(value.len()).expect("short"));
        b.extend_from_slice(value.as_bytes());
        b.extend(literal_block(&[("x-after", "1")]));
        raw_frame(kind::HEADERS, flags::END_HEADERS | flags::END_STREAM, 1, &b)
    };
    for (value, goaway) in [("", true), ("x", false)] {
        let (mut c, task) = start(p.clone(), TestHandler::hello());
        c.handshake().await;
        settled(&mut c).await;
        c.send(&block(b"\x00\x02Ab", value)).await;
        c.frames_until(ended(1)).await;
        c.send(&raw_frame(kind::PING, 0, 0, b"12345678")).await;
        let frames = c.frames_until(|f| f.header.kind == kind::PING).await;
        assert_eq!(goaway_of(&frames).is_some(), goaway, "value {value:?}");
        drop(task);
    }
}

#[tokio::test]
async fn an_earlier_fault_is_the_first_one_whatever_comes_empty_after_it() {
    let p = persona_with(|p| {
        p.request_checks.method_token = true;
        p.request_checks.path_origin_form = true;
        p.request_checks.scheme_http_or_https = true;
        p.request_checks.authority_token = true;
        let listed = Reaction::Respond {
            status: 400,
            headers: Vec::new(),
            body: "no".into(),
            goaway_on_later_literal_names: Some(ErrorCode::PROTOCOL_ERROR),
        };
        for v in [
            Violation::EmptyPseudoHeader,
            Violation::InvalidMethod,
            Violation::InvalidPath,
            Violation::InvalidScheme,
            Violation::InvalidAuthority,
        ] {
            p.errors.reactions.insert(v, listed.clone());
        }
    });
    let method = (":method", "GET");
    let scheme = (":scheme", "http");
    let authority = (":authority", "decoy.test");
    let path = (":path", "/");
    let empty_authority = (":authority", "");
    let after = ("x-after", "1");
    for (fields, goaway) in [
        // The empty value is the first fault.
        (vec![method, scheme, empty_authority, path, after], true),
        (
            vec![(":method", "g t"), scheme, empty_authority, path, after],
            false,
        ),
        (
            vec![method, (":path", "a"), empty_authority, scheme, after],
            false,
        ),
        (
            vec![method, (":scheme", "ftp"), empty_authority, path, after],
            false,
        ),
        (
            vec![method, (":authority", "a b"), scheme, (":path", ""), after],
            false,
        ),
        (vec![method, authority, scheme, (":path", ""), after], true),
    ] {
        let (mut c, task) = start(p.clone(), TestHandler::hello());
        c.handshake().await;
        settled(&mut c).await;
        c.send(&headers(1, &fields)).await;
        c.frames_until(ended(1)).await;
        c.send(&raw_frame(kind::PING, 0, 0, b"12345678")).await;
        let frames = c.frames_until(|f| f.header.kind == kind::PING).await;
        assert_eq!(goaway_of(&frames).is_some(), goaway, "{fields:?}");
        drop(task);
    }
}

/// The kinds of the acknowledgements among `frames`.
fn acknowledgements(frames: &[RawFrame]) -> Vec<u8> {
    frames
        .iter()
        .filter(|f| {
            matches!(f.header.kind, kind::PING | kind::SETTINGS) && f.header.flags & flags::ACK != 0
        })
        .map(|f| f.header.kind)
        .collect()
}

fn ping_and_settings() -> Vec<u8> {
    let mut b = BytesMut::from(&raw_frame(kind::PING, 0, 0, b"12345678")[..]);
    frame::encode_settings(&mut b, false, &[]);
    b.to_vec()
}

fn goaway_frame() -> Vec<u8> {
    raw_frame(kind::GOAWAY, 0, 0, &[0; 8])
}

#[tokio::test]
async fn nothing_is_acknowledged_after_a_goaway_that_ends_the_connection() {
    let p = persona_with(|p| {
        p.data.respond_inline = true;
        p.goaway.on_client_goaway = ClientGoawayReaction::ReplyWhenIdle {
            code: ErrorCode::NO_ERROR,
            debug: String::new(),
        };
        p.errors.reactions.insert(
            Violation::UppercaseHeaderName,
            Reaction::Respond {
                status: 400,
                headers: Vec::new(),
                body: "no".into(),
                goaway_on_later_literal_names: Some(ErrorCode::PROTOCOL_ERROR),
            },
        );
    });
    // The engine's own GOAWAY after an answer, and its reply to the client's.
    for (first, code) in [
        (
            headers(1, &get_with(&[("Ab", ""), ("x-after", "1")])),
            ErrorCode::PROTOCOL_ERROR,
        ),
        (goaway_frame(), ErrorCode::NO_ERROR),
    ] {
        let (mut c, task) = start(p.clone(), TestHandler::hello());
        c.handshake().await;
        settled(&mut c).await;
        let mut write = first;
        write.extend(ping_and_settings());
        c.send(&write).await;
        let frames = c.frames_until_close().await;
        assert_eq!(goaway_of(&frames).map(|g| g.1), Some(code));
        assert_eq!(acknowledgements(&frames), Vec::<u8>::new(), "{code:?}");
        task.await.expect("join");
    }
    // Without a GOAWAY both are acknowledged.
    let (mut c, task) = start(p, TestHandler::hello());
    c.handshake().await;
    settled(&mut c).await;
    c.send(&ping_and_settings()).await;
    let frames = c
        .frames_until(|f| f.header.kind == kind::SETTINGS && f.header.flags & flags::ACK != 0)
        .await;
    assert_eq!(acknowledgements(&frames), [kind::PING, kind::SETTINGS]);
    drop(task);
}

#[tokio::test]
async fn a_client_that_leaves_before_any_response_gets_nothing_queued() {
    for discard in [false, true] {
        let p = persona_with(|p| {
            p.data.respond_inline = false;
            p.errors.discard_queued_frames = discard;
            p.goaway.on_client_goaway = ClientGoawayReaction::ReplyWhenIdle {
                code: ErrorCode::NO_ERROR,
                debug: String::new(),
            };
        });
        let (mut c, task) = start(p, TestHandler::hello());
        c.handshake().await;
        settled(&mut c).await;
        let mut write = ping_and_settings();
        write.extend(headers(1, &GET));
        write.extend(goaway_frame());
        c.send(&write).await;
        let frames = c.frames_until_close().await;
        let expected: &[u8] = if discard {
            &[]
        } else {
            &[kind::PING, kind::SETTINGS]
        };
        assert_eq!(acknowledgements(&frames), expected, "discard {discard}");
        assert_eq!(goaway_of(&frames), None);
        task.await.expect("join");
    }
}

#[tokio::test]
async fn the_path_of_a_connect_is_read_where_the_persona_says_so() {
    for parsed in [false, true] {
        let p = persona_with(|p| {
            p.request_checks.connect_path_parsed = parsed;
            p.errors
                .reactions
                .insert(Violation::ConnectWithTarget, respond(405, "target"));
            p.errors
                .reactions
                .insert(Violation::InvalidPath, respond(400, "path"));
        });
        for (path, is_one) in [
            ("/", true),
            ("/%41", true),
            ("/a/..", true),
            ("/a/b/../..", true),
            ("/?%", true),
            ("/...", true),
            ("/%", false),
            ("/%4", false),
            ("/%zz", false),
            ("/%00", false),
            ("/a b", false),
            ("a", false),
            ("/..", false),
            ("/a/../..", false),
            ("/%2e%2e", false),
            ("/.%2E/", false),
            ("/a%2f../..", false),
        ] {
            let fields = [
                (":method", "CONNECT"),
                (":scheme", "https"),
                (":authority", "a.test"),
                (":path", path),
            ];
            let got = outcome(p.clone(), &fields).await.expect("a response").0;
            let want = if parsed && !is_one { "400" } else { "405" };
            assert_eq!(got, want, "{path} {parsed}");
        }
    }
}

/// Advances the paused clock and returns the frames that came.
async fn frames_within(c: &mut RawClient, time: Duration) -> Vec<RawFrame> {
    let mut out = Vec::new();
    let end = tokio::time::Instant::now() + time;
    while let Ok(Some(f)) = tokio::time::timeout_at(end, c.frame()).await {
        out.push(f);
    }
    out
}

#[tokio::test(start_paused = true)]
async fn a_header_block_time_that_runs_from_the_frame_header() {
    for from_header in [false, true] {
        let p = persona_with(|p| {
            p.timeouts.idle_ms = 4_000;
            p.timeouts.header_block_ms = Some(2_000);
            p.timeouts.header_block_from_frame_header = from_header;
            p.errors.reactions.insert(
                Violation::HeaderBlockTimeout,
                Reaction::RstStream {
                    code: ErrorCode::CANCEL,
                },
            );
        });
        let (mut c, task) = start(p, TestHandler::hello());
        c.handshake().await;
        settled(&mut c).await;
        let request = headers(1, &GET);
        c.send(&request[..12]).await;
        let frames = frames_within(&mut c, Duration::from_millis(2_500)).await;
        assert_eq!(
            rst_of(&frames, 1),
            from_header.then_some(ErrorCode::CANCEL),
            "from header {from_header}"
        );
        if from_header {
            // What is left of the block is read and dropped, and the next request served.
            c.send(&request[12..]).await;
            c.send(&headers(3, &GET)).await;
            let frames = c.frames_until(ended(3)).await;
            assert_eq!(body_of(&frames, 3), b"hello");
            assert_eq!(body_of(&frames, 1), b"");
        }
        drop(task);
    }
}

#[tokio::test(start_paused = true)]
async fn pings_hold_off_a_send_stall_where_the_persona_says_so() {
    for resets in [false, true] {
        let p = persona_with(|p| {
            p.timeouts.send_stall_ms = 2_000;
            p.timeouts.send_stall_resets_on_input = resets;
            p.limits.ping_flood.max = 100;
        });
        let (mut c, task) = start(p, TestHandler::hello());
        handshake_without_window(&mut c).await;
        settled(&mut c).await;
        c.send(&headers(1, &GET)).await;
        let mut frames = Vec::new();
        for _ in 0..6 {
            frames.extend(frames_within(&mut c, Duration::from_millis(500)).await);
            c.send(&raw_frame(kind::PING, 0, 0, b"12345678")).await;
        }
        let ended_early = rst_of(&frames, 1).is_some() || goaway_of(&frames).is_some();
        assert_eq!(ended_early, !resets, "resets {resets}");
        drop(task);
    }
}

#[tokio::test(start_paused = true)]
async fn the_goaway_of_an_idle_connection_may_leave_refused_streams_out() {
    for (policy, last) in [(None, 1), (Some(LastStreamPolicy::HighestAnswered), 0)] {
        let p = persona_with(|p| {
            p.timeouts.idle_ms = 2_000;
            p.goaway.shutdown_last_stream = policy;
            p.errors.reactions.insert(
                Violation::IdleTimeout,
                Reaction::Goaway {
                    code: ErrorCode::NO_ERROR,
                    debug: String::new(),
                    followed_by: None,
                },
            );
            p.errors.reactions.insert(
                Violation::UppercaseHeaderName,
                Reaction::RstStream {
                    code: ErrorCode::PROTOCOL_ERROR,
                },
            );
        });
        let (mut c, task) = start(p, TestHandler::hello());
        c.handshake().await;
        settled(&mut c).await;
        c.send(&headers(1, &get_with(&[("X-Test", "1")]))).await;
        let frames = c.frames_until_close().await;
        assert_eq!(rst_of(&frames, 1), Some(ErrorCode::PROTOCOL_ERROR));
        assert_eq!(goaway_of(&frames), Some((last, ErrorCode::NO_ERROR)));
        task.await.expect("join");
    }
}

/// Answers only once it has been polled a second time, as a handler that awaits anything.
struct Later;

impl H2Handler for Later {
    fn handle<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _request: H2Request,
    ) -> BoxFuture<'a, ResponsePlan> {
        Box::pin(async {
            tokio::task::yield_now().await;
            ResponsePlan::Respond(Response::new(200).body("later"))
        })
    }
}

/// Six GETs in one write against a limit of four: what is served depends on whether the
/// handler answers at once (see "Known gaps" in the README).
#[tokio::test]
async fn a_burst_is_served_in_full_only_by_a_handler_that_answers_at_once() {
    let p = persona_with(|p| p.data.respond_inline = true);
    let mut burst = Vec::new();
    for i in 0..6 {
        burst.extend(headers(1 + 2 * i, &GET));
    }
    let now: Arc<dyn H2Handler> = TestHandler::hello();
    let later: Arc<dyn H2Handler> = Arc::new(Later);
    for (handler, served, refused) in [(now, 6, 0), (later, 4, 2)] {
        let (client, server) = tokio::io::duplex(1 << 20);
        let task = tokio::spawn(serve_connection(
            server,
            ConnInfo::for_test(),
            Arc::new(p.clone()),
            handler,
            Arc::new(TestEnv::default()),
        ));
        let mut c = RawClient::new(client);
        c.handshake().await;
        settled(&mut c).await;
        c.send(&burst).await;
        let mut done = (0, 0);
        while done.0 + done.1 < 6 {
            let f = c.frame().await.expect("a frame");
            if f.header.kind == kind::RST_STREAM {
                done.1 += 1;
            } else if f.header.kind == kind::DATA && f.header.flags & flags::END_STREAM != 0 {
                done.0 += 1;
            }
        }
        assert_eq!(done, (served, refused));
        drop(task);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Any bytes in the fields the new checks read, against the captured personas: no
    /// panic, and every connection ends.
    #[test]
    fn hostile_request_values_against_the_captured_personas(
        authority in proptest::collection::vec(any::<u8>(), 0..300),
        value in proptest::collection::vec(any::<u8>(), 0..64),
        connect in any::<bool>(),
        twice in any::<bool>(),
    ) {
        let mut block = BytesMut::new();
        let mut field = |name: &[u8], value: &[u8]| {
            // Literal without indexing, lengths as HPACK integers.
            block.put_u8(0x00);
            for part in [name, value] {
                let mut len = part.len();
                if len < 127 {
                    block.put_u8(len as u8);
                } else {
                    block.put_u8(127);
                    len -= 127;
                    while len >= 128 {
                        block.put_u8((len % 128) as u8 | 128);
                        len /= 128;
                    }
                    block.put_u8(len as u8);
                }
                block.extend_from_slice(part);
            }
        };
        if connect {
            field(b":method", b"CONNECT");
        } else {
            field(b":method", b"GET");
            field(b":scheme", &value);
            field(b":path", b"/");
        }
        field(b":authority", &authority);
        for _ in 0..1 + usize::from(twice) {
            field(b"host", &authority);
            field(b"expect", &value);
        }
        field(b"x-t", &value);
        let request = raw_frame(kind::HEADERS, flags::END_HEADERS | flags::END_STREAM, 1, &block);
        for profile in ["nginx/1.30.9", "apache-httpd/2.4.72"] {
            let path = format!(
                "{}/../../profiles/h2/{profile}/persona.yaml",
                env!("CARGO_MANIFEST_DIR")
            );
            let p = persona(&std::fs::read_to_string(path).expect("captured persona"));
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .expect("runtime");
            rt.block_on(async {
                let (mut c, task) = start(p, TestHandler::hello());
                c.handshake().await;
                c.send(&request).await;
                c.send(&raw_frame(kind::GOAWAY, 0, 0, &[0; 8])).await;
                let frames = c.frames_until_close().await;
                assert!(!frames.is_empty());
                drop(c);
                task.await.expect("no panic");
            });
        }
    }
}
