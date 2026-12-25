//! Proportional bandwidth sharing (RFC 7540 tree and RFC 9218 urgency), PRIORITY_UPDATE and
//! server push, observed with the raw frame client and with the `h2` crate.

mod common;

use std::collections::BTreeMap;

use bytes::{BufMut, Bytes, BytesMut};
use common::*;
use rsh_base::{BoxFuture, ConnInfo};
use rsh_http2::frame::{self, Frame, FrameHeader, SettingEntry, SettingId, flags, kind};
use rsh_http2::{
    ErrorCode, H2Event, H2Handler, H2Persona, H2Request, PriorityMode, PriorityShare,
    PushPlacement, PushPolicy, PushPromiseSpec, PushRule, Response, ResponsePlan, StreamingRequest,
};

/// Body length of every response in the scheduling tests: ten DATA frames.
const BODY: usize = 10_000;

fn shared(priority: PriorityMode) -> H2Persona {
    let mut p = alpha();
    p.data.priority = priority;
    p.data.priority_share = PriorityShare::Proportional;
    p.data.max_frame_size = 1_000;
    p.limits.max_concurrent_streams = 16;
    p
}

fn bodies() -> std::sync::Arc<TestHandler> {
    TestHandler::new(|_| ResponsePlan::Respond(Response::new(200).body(vec![b'x'; BODY])))
}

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

/// The five bytes of an RFC 7540 priority block; `weight` is the effective one (1 to 256).
fn dep(exclusive: bool, on: u32, weight: u16) -> [u8; 5] {
    let id = (on | if exclusive { 0x8000_0000 } else { 0 }).to_be_bytes();
    [id[0], id[1], id[2], id[3], (weight - 1) as u8]
}

fn priority_update(sid: u32, value: &str) -> Vec<u8> {
    let mut payload = sid.to_be_bytes().to_vec();
    payload.extend_from_slice(value.as_bytes());
    raw(0x10, 0, 0, &payload)
}

/// Sends the preface with a zero stream window, so that no DATA moves before [`release`].
async fn hold(c: &mut RawClient) {
    let mut b = BytesMut::from(&frame::PREFACE[..]);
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

async fn request(c: &mut RawClient, sid: u32, priority: Option<[u8; 5]>, field: Option<&str>) {
    let mut fields = vec![
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", "decoy.test"),
        (":path", "/"),
    ];
    if let Some(v) = field {
        fields.push(("priority", v));
    }
    let block = c.block(&fields);
    let mut payload = priority.map_or_else(Vec::new, |p| p.to_vec());
    payload.extend_from_slice(&block);
    let mut f = flags::END_STREAM | flags::END_HEADERS;
    if priority.is_some() {
        f |= flags::PRIORITY;
    }
    let bytes = raw(kind::HEADERS, f, sid, &payload);
    c.send(&bytes).await;
}

/// Waits for the response HEADERS of `n` streams, opens the windows and returns the stream
/// of every DATA frame in the order received.
async fn release(c: &mut RawClient, n: usize) -> Vec<u32> {
    let mut headers = 0;
    while headers < n {
        let f = c.frame().await.expect("response headers");
        assert_ne!(f.header.kind, kind::DATA, "DATA with a zero window");
        assert_ne!(f.header.kind, kind::GOAWAY, "{:?}", f.decode());
        headers += usize::from(f.header.kind == kind::HEADERS);
    }
    let mut b = BytesMut::new();
    frame::encode_window_update(&mut b, 0, 1 << 24);
    frame::encode_settings(
        &mut b,
        false,
        &[SettingEntry {
            id: SettingId::INITIAL_WINDOW_SIZE,
            value: 1 << 20,
        }],
    );
    c.send(&b).await;
    let (mut order, mut ended) = (Vec::new(), 0);
    while ended < n {
        let f = c.frame().await.expect("data");
        if f.header.kind == kind::DATA {
            order.push(f.header.stream_id);
            ended += usize::from(f.header.flags & flags::END_STREAM != 0);
        }
    }
    order
}

fn count(order: &[u32], first: usize, sid: u32) -> usize {
    order.iter().take(first).filter(|&&s| s == sid).count()
}

/// Whether every frame of `sid` comes before any other stream's.
fn served_alone_first(order: &[u32], sid: u32) -> bool {
    order.iter().take(10).all(|&s| s == sid)
}

#[tokio::test]
async fn rfc9218_urgency_and_the_incremental_flag_divide_the_bytes() {
    let (mut c, task) = start(shared(PriorityMode::Rfc9218), bodies());
    hold(&mut c).await;
    request(&mut c, 1, None, Some("i")).await;
    request(&mut c, 3, None, Some("u=3, i=?1")).await;
    request(&mut c, 5, None, Some("u=0")).await;
    request(&mut c, 7, None, None).await;
    request(&mut c, 9, None, None).await;
    let order = release(&mut c, 5).await;
    // Urgency 0 alone first.
    assert!(served_alone_first(&order, 5), "{order:?}");
    // Then the two incremental streams and the first sequential one take turns.
    let turn = &order[10..40];
    for sid in [1, 3, 7] {
        assert_eq!(count(turn, 30, sid), 10, "{order:?}");
    }
    assert!(
        turn.windows(3).all(|w| w[0] != w[1] && w[0] != w[2]),
        "{order:?}"
    );
    // The second sequential stream waits for the first.
    assert!(order[40..].iter().all(|&s| s == 9), "{order:?}");
    drop(c);
    task.await.expect("join");
}

#[tokio::test]
async fn rfc7540_weights_divide_the_bytes() {
    let (mut c, task) = start(shared(PriorityMode::Rfc7540), bodies());
    hold(&mut c).await;
    request(&mut c, 1, Some(dep(false, 0, 8)), None).await;
    request(&mut c, 3, Some(dep(false, 0, 24)), None).await;
    let order = release(&mut c, 2).await;
    let heavy = count(&order, 12, 3);
    assert!((8..=10).contains(&heavy), "{order:?}");
    drop(c);
    task.await.expect("join");
}

#[tokio::test]
async fn rfc7540_exclusive_flag_puts_the_stream_above_its_siblings() {
    for exclusive in [false, true] {
        let (mut c, task) = start(shared(PriorityMode::Rfc7540), bodies());
        hold(&mut c).await;
        request(&mut c, 1, None, None).await;
        request(&mut c, 3, None, None).await;
        request(&mut c, 5, Some(dep(exclusive, 0, 16)), None).await;
        let order = release(&mut c, 3).await;
        assert_eq!(served_alone_first(&order, 5), exclusive, "{order:?}");
        if exclusive {
            // Its former siblings, now its children, share what follows.
            assert_eq!(count(&order[10..], 10, 1), 5, "{order:?}");
        } else {
            assert_eq!(count(&order, 30, 5), 10, "{order:?}");
            assert_eq!(count(&order, 6, 5), 2, "{order:?}");
        }
        drop(c);
        task.await.expect("join");
    }
}

#[tokio::test]
async fn rfc7540_reprioritising_under_a_dependant_moves_it_up_first() {
    let (mut c, task) = start(shared(PriorityMode::Rfc7540), bodies());
    hold(&mut c).await;
    request(&mut c, 1, None, None).await;
    request(&mut c, 3, Some(dep(false, 1, 16)), None).await;
    request(&mut c, 5, Some(dep(false, 3, 16)), None).await;
    // 1 now depends on 5, its grandchild: 5 takes its place at the root, then 1 under 5.
    let frame = raw(kind::PRIORITY, 0, 1, &dep(false, 5, 16));
    c.send(&frame).await;
    let order = release(&mut c, 3).await;
    assert!(served_alone_first(&order, 5), "{order:?}");
    assert!(order[10..20].iter().all(|&s| s == 1), "{order:?}");
    assert!(order[20..].iter().all(|&s| s == 3), "{order:?}");
    drop(c);
    task.await.expect("join");
}

#[tokio::test]
async fn rfc7540_dependants_of_a_finished_stream_stay_below_its_parent() {
    // 1 is the parent of 3 (short) and 3 of 5: when 3 ends, 5 stays below 1.
    let h = TestHandler::new(|r| {
        let len = if r.stream_id == 3 { 0 } else { BODY };
        ResponsePlan::Respond(Response::new(200).body(vec![b'x'; len]))
    });
    let (mut c, task) = start(shared(PriorityMode::Rfc7540), h);
    hold(&mut c).await;
    request(&mut c, 1, None, None).await;
    request(&mut c, 3, Some(dep(false, 1, 16)), None).await;
    request(&mut c, 5, Some(dep(false, 3, 16)), None).await;
    // Stream 3 has no body and ends with its HEADERS.
    let order = release_after(&mut c, 3, 2).await;
    assert!(served_alone_first(&order, 1), "{order:?}");
    drop(c);
    task.await.expect("join");
}

/// [`release`] when only `with_data` of the `n` responses have a body.
async fn release_after(c: &mut RawClient, n: usize, with_data: usize) -> Vec<u32> {
    let mut headers = 0;
    while headers < n {
        let f = c.frame().await.expect("response headers");
        headers += usize::from(f.header.kind == kind::HEADERS);
    }
    let mut b = BytesMut::new();
    frame::encode_window_update(&mut b, 0, 1 << 24);
    frame::encode_settings(
        &mut b,
        false,
        &[SettingEntry {
            id: SettingId::INITIAL_WINDOW_SIZE,
            value: 1 << 20,
        }],
    );
    c.send(&b).await;
    let (mut order, mut ended) = (Vec::new(), 0);
    while ended < with_data {
        let f = c.frame().await.expect("data");
        if f.header.kind == kind::DATA {
            order.push(f.header.stream_id);
            ended += usize::from(f.header.flags & flags::END_STREAM != 0);
        }
    }
    order
}

#[tokio::test]
async fn priority_update_before_the_stream_opens_is_applied_and_beats_the_field() {
    let (mut c, task) = start(shared(PriorityMode::Rfc9218), bodies());
    hold(&mut c).await;
    c.send(&priority_update(3, "u=0")).await;
    // The most recent one counts.
    c.send(&priority_update(5, "u=0")).await;
    c.send(&priority_update(5, "u=7")).await;
    request(&mut c, 1, None, None).await;
    request(&mut c, 3, None, Some("u=6")).await;
    request(&mut c, 5, None, Some("u=0")).await;
    let order = release(&mut c, 3).await;
    assert!(served_alone_first(&order, 3), "{order:?}");
    assert!(order[10..20].iter().all(|&s| s == 1), "{order:?}");
    drop(c);
    task.await.expect("join");
}

#[tokio::test]
async fn priority_update_of_an_open_stream_replaces_every_parameter() {
    let (mut c, task) = start(shared(PriorityMode::Rfc9218), bodies());
    hold(&mut c).await;
    request(&mut c, 1, None, Some("u=2")).await;
    request(&mut c, 3, None, Some("u=0")).await;
    // No `u`: the urgency returns to 3, behind stream 1.
    c.send(&priority_update(3, "i")).await;
    let order = release(&mut c, 2).await;
    assert!(served_alone_first(&order, 1), "{order:?}");
    drop(c);
    task.await.expect("join");
}

#[tokio::test]
async fn priority_updates_that_rfc9218_forbids_are_protocol_errors() {
    let mut many = Vec::new();
    for sid in [1u32, 3, 5] {
        many.extend(priority_update(sid, "u=1"));
    }
    let mut on_stream = vec![0, 0, 0, 1, b'i'];
    on_stream = raw(0x10, 0, 1, &on_stream);
    for (bytes, what) in [
        (priority_update(0, "u=1"), "stream 0"),
        (priority_update(2, "u=1"), "a push stream not promised"),
        (many, "more idle streams than the limit"),
        (on_stream, "a frame on a stream"),
    ] {
        let mut p = shared(PriorityMode::Rfc9218);
        advertise_concurrent(&mut p, 2);
        let (mut c, task) = start(p, bodies());
        c.handshake().await;
        c.send(&bytes).await;
        let code = c
            .frames_until_close()
            .await
            .iter()
            .find_map(|f| match f.decode() {
                Frame::Goaway { code, .. } => Some(code),
                _ => None,
            });
        assert_eq!(code, Some(ErrorCode::PROTOCOL_ERROR), "{what}");
        task.await.expect("join");
    }
}

/// Sets the advertised SETTINGS_MAX_CONCURRENT_STREAMS.
fn advertise_concurrent(p: &mut H2Persona, value: u32) {
    let setting = p
        .preface
        .settings
        .iter_mut()
        .find(|e| e.id == SettingId::MAX_CONCURRENT_STREAMS)
        .expect("the fixture advertises it");
    setting.value = value;
}

/// RFC 9218 §7.1 counts idle prioritised streams against the advertised setting, not against
/// the engine's own bound on open streams.
#[tokio::test]
async fn idle_streams_are_counted_against_the_advertised_setting() {
    let mut p = shared(PriorityMode::Rfc9218);
    p.limits.max_concurrent_streams = 2;
    let (mut c, task) = start(p, bodies());
    c.handshake().await;
    for sid in [1u32, 3, 5] {
        c.send(&priority_update(sid, "u=1")).await;
    }
    c.get(1, "/").await;
    loop {
        let f = c.frame().await.expect("frame");
        assert_ne!(f.header.kind, kind::GOAWAY, "{:?}", f.decode());
        if f.header.kind == kind::HEADERS {
            break;
        }
    }
    drop(c);
    task.await.expect("join");
}

#[tokio::test]
async fn an_urgency_with_parameters_is_read() {
    let (mut c, task) = start(shared(PriorityMode::Rfc9218), bodies());
    hold(&mut c).await;
    request(&mut c, 1, None, Some("u=2")).await;
    request(&mut c, 3, None, Some("u=1;x, u=7x")).await;
    let order = release(&mut c, 2).await;
    assert!(served_alone_first(&order, 3), "{order:?}");
    drop(c);
    task.await.expect("join");
}

// ---------------------------------------------------------------------------------------------
// Push
// ---------------------------------------------------------------------------------------------

fn pushing(placement: PushPlacement) -> H2Persona {
    let mut p = alpha();
    p.limits.max_concurrent_streams = 16;
    p.push = Some(PushPolicy {
        placement,
        pseudo_order: [":method", ":scheme", ":authority", ":path"]
            .map(String::from)
            .to_vec(),
        copy_headers: vec!["user-agent".into()],
        max_per_response: 3,
        max_per_connection: 4,
        urgency: 3,
        incremental: false,
        rules: vec![PushRule {
            path: "/index*".into(),
            method: "GET".into(),
            statuses: vec![],
            promises: vec![
                PushPromiseSpec::get("/style.css").header("accept", "text/css"),
                PushPromiseSpec::get("/app.js"),
            ],
        }],
    });
    p
}

fn echo_path() -> std::sync::Arc<TestHandler> {
    TestHandler::new(|r| {
        let path = r.path().map_or_else(Vec::new, |p| p.to_vec());
        ResponsePlan::Respond(Response::new(200).body(path))
    })
}

async fn get_index(c: &mut RawClient, sid: u32) {
    let block = c.block(&[
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", "decoy.test"),
        (":path", "/index"),
        ("user-agent", "probe/1"),
    ]);
    let mut b = BytesMut::new();
    frame::encode_header_block(&mut b, sid, &block, true, 16_384);
    c.send(&b).await;
}

/// What the server sent until streams `ends` ended: the frame sequence, the promised
/// request blocks by promised id and the body of each stream.
struct Exchange {
    sequence: Vec<(u8, u32)>,
    promises: BTreeMap<u32, (u32, Vec<(String, String)>)>,
    bodies: BTreeMap<u32, Vec<u8>>,
}

async fn exchange(c: &mut RawClient, ends: &[u32]) -> Exchange {
    let mut x = Exchange {
        sequence: Vec::new(),
        promises: BTreeMap::new(),
        bodies: BTreeMap::new(),
    };
    let mut open: Vec<u32> = ends.to_vec();
    while !open.is_empty() {
        let f = c.frame().await.expect("frame");
        let sid = f.header.stream_id;
        match f.decode() {
            Frame::PushPromise {
                promised_stream_id,
                fragment,
                ..
            } => {
                let fields = decode_fields(&mut c.decoder, &fragment);
                x.promises.insert(promised_stream_id, (sid, fields));
                x.sequence.push((kind::PUSH_PROMISE, sid));
            }
            Frame::Headers { fragment, .. } => {
                decode_fields(&mut c.decoder, &fragment);
                x.sequence.push((kind::HEADERS, sid));
            }
            Frame::Data { data, .. } => {
                x.bodies.entry(sid).or_default().extend_from_slice(&data);
                x.sequence.push((kind::DATA, sid));
            }
            Frame::Goaway { code, debug, .. } => panic!("GOAWAY {code:?} {debug:?}"),
            _ => continue,
        }
        if f.header.kind != kind::PUSH_PROMISE && f.header.flags & flags::END_STREAM != 0 {
            open.retain(|&s| s != sid);
        }
    }
    x
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

#[tokio::test]
async fn a_push_rule_promises_and_answers_on_even_streams() {
    let h = echo_path();
    let (mut c, task) = start(pushing(PushPlacement::BeforeHeaders), h.clone());
    c.handshake().await;
    get_index(&mut c, 1).await;
    let x = exchange(&mut c, &[1, 2, 4]).await;
    assert_eq!(
        &x.sequence[..3],
        [
            (kind::PUSH_PROMISE, 1),
            (kind::PUSH_PROMISE, 1),
            (kind::HEADERS, 1)
        ]
    );
    let base = |path: &'static str| {
        pairs(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":authority", "decoy.test"),
            (":path", path),
            ("user-agent", "probe/1"),
        ])
    };
    let mut css = base("/style.css");
    css.extend(pairs(&[("accept", "text/css")]));
    assert_eq!(x.promises[&2], (1, css));
    assert_eq!(x.promises[&4], (1, base("/app.js")));
    assert_eq!(x.bodies[&2], b"/style.css");
    assert_eq!(x.bodies[&4], b"/app.js");
    drop(c);
    let s = task.await.expect("join");
    assert_eq!(s.pushes_promised, 2);
    assert_eq!(s.requests, 1, "promised requests are not the client's");
    let pushed: Vec<_> = h.requests().iter().map(|r| r.meta.pushed_from).collect();
    assert_eq!(pushed, [None, Some(1), Some(1)]);
    let events = h.events();
    assert!(events.iter().any(|e| matches!(
        e,
        H2Event::PushPromised { stream_id: 1, promised_stream_id: 4, path, .. } if path == "/app.js"
    )));
}

#[tokio::test]
async fn placement_after_headers_and_the_connection_limit() {
    let (mut c, task) = start(pushing(PushPlacement::AfterHeaders), echo_path());
    c.handshake().await;
    get_index(&mut c, 1).await;
    let x = exchange(&mut c, &[1, 2, 4]).await;
    assert_eq!(
        &x.sequence[..3],
        [
            (kind::HEADERS, 1),
            (kind::PUSH_PROMISE, 1),
            (kind::PUSH_PROMISE, 1)
        ]
    );
    // max_per_connection 4: two more, then none.
    get_index(&mut c, 3).await;
    let x = exchange(&mut c, &[3, 6, 8]).await;
    assert_eq!(x.promises.keys().copied().collect::<Vec<_>>(), [6, 8]);
    get_index(&mut c, 5).await;
    let x = exchange(&mut c, &[5]).await;
    assert!(x.promises.is_empty());
    drop(c);
    assert_eq!(task.await.expect("join").pushes_promised, 4);
}

#[tokio::test]
async fn the_clients_settings_forbid_or_limit_pushes() {
    for (id, value, expected) in [
        (SettingId::ENABLE_PUSH, 0, 0),
        (SettingId::MAX_CONCURRENT_STREAMS, 0, 0),
        (SettingId::MAX_CONCURRENT_STREAMS, 1, 1),
    ] {
        let (mut c, task) = start(pushing(PushPlacement::BeforeHeaders), echo_path());
        let mut b = BytesMut::from(&frame::PREFACE[..]);
        frame::encode_settings(&mut b, false, &[SettingEntry { id, value }]);
        c.send(&b).await;
        get_index(&mut c, 1).await;
        let ends: Vec<u32> = [1, 2].into_iter().take(1 + expected).collect();
        let x = exchange(&mut c, &ends).await;
        assert_eq!(x.promises.len(), expected, "{id:?}={value}");
        drop(c);
        assert_eq!(task.await.expect("join").pushes_promised, expected as u32);
    }
}

#[tokio::test]
async fn a_cancelled_push_is_not_a_rapid_reset() {
    let h = TestHandler::new(|r| {
        let mut resp = Response::new(200).body("x");
        if r.meta.pushed_from.is_some() {
            resp.delay_ms = 30_000;
        }
        ResponsePlan::Respond(resp)
    });
    let mut p = pushing(PushPlacement::BeforeHeaders);
    p.limits.rapid_reset.as_mut().expect("fixture rate").max = 1;
    let (mut c, task) = start(p, h);
    c.handshake().await;
    get_index(&mut c, 1).await;
    exchange(&mut c, &[1]).await;
    for sid in [2, 4] {
        let mut b = BytesMut::new();
        frame::encode_rst_stream(&mut b, sid, ErrorCode::CANCEL);
        c.send(&b).await;
    }
    c.get(3, "/other").await;
    exchange(&mut c, &[3]).await;
    drop(c);
    let s = task.await.expect("join");
    assert_eq!((s.pushes_promised, s.requests), (2, 2));
}

#[tokio::test]
async fn a_handler_adds_promises_of_its_own() {
    let h = TestHandler::new(|r| {
        let mut resp = Response::new(200).body("x");
        if r.path().is_some_and(|p| p == "/") {
            // The second is not a request a server may promise and is left out.
            let mut post = PushPromiseSpec::get("/form");
            post.method = "POST".into();
            resp = resp
                .promise(PushPromiseSpec::get("/a"))
                .promise(post)
                .promise(PushPromiseSpec::get("relative"))
                .promise(PushPromiseSpec::get("/b"))
                .promise(PushPromiseSpec::get("/c"))
                .promise(PushPromiseSpec::get("/d"));
        }
        ResponsePlan::Respond(resp)
    });
    // With a push section: at most 3 per response.
    let (mut c, task) = start(pushing(PushPlacement::BeforeHeaders), h.clone());
    c.handshake().await;
    c.get(1, "/").await;
    let x = exchange(&mut c, &[1, 2, 4, 6]).await;
    let paths: Vec<_> = x.promises.values().map(|p| p.1[3].1.clone()).collect();
    assert_eq!(paths, ["/a", "/b", "/c"]);
    drop(c);
    task.await.expect("join");

    // Without one the persona never pushes.
    let (mut c, task) = start(alpha(), h);
    c.handshake().await;
    c.get(1, "/").await;
    let x = exchange(&mut c, &[1]).await;
    assert!(x.promises.is_empty());
    drop(c);
    assert_eq!(task.await.expect("join").pushes_promised, 0);
}

/// Promises with its writer before the response, as a streaming handler does.
struct Writer;

impl H2Handler for Writer {
    fn handle<'a>(&'a self, _: &'a ConnInfo, r: H2Request) -> BoxFuture<'a, ResponsePlan> {
        let body = r.path().map_or_else(Vec::new, |p| p.to_vec());
        Box::pin(async move { ResponsePlan::Respond(Response::new(200).body(body)) })
    }

    fn stream_request(&self, _: &ConnInfo, _: &H2Request) -> bool {
        true
    }

    fn handle_stream<'a>(
        &'a self,
        _: &'a ConnInfo,
        s: StreamingRequest,
    ) -> BoxFuture<'a, ResponsePlan> {
        Box::pin(async move {
            let w = s.writer;
            let _ = w.promise(PushPromiseSpec::get("/early"));
            let _ = w.headers(200, vec![], false);
            let _ = w.data(Bytes::from_static(b"done"), true).await;
            ResponsePlan::NoResponse
        })
    }
}

#[tokio::test]
async fn a_streaming_handler_promises_with_its_writer() {
    let mut p = pushing(PushPlacement::BeforeHeaders);
    p.push.as_mut().expect("push").rules.clear();
    let (io, server) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(async move {
        rsh_http2::serve_connection(
            server,
            ConnInfo::for_test(),
            std::sync::Arc::new(p),
            std::sync::Arc::new(Writer),
            test_env(),
        )
        .await
        .expect("persona")
    });
    let mut c = RawClient::new(io);
    c.handshake().await;
    // A body that is still to come makes the request a streamed one.
    let block = c.block(&[
        (":method", "POST"),
        (":scheme", "http"),
        (":authority", "decoy.test"),
        (":path", "/"),
    ]);
    let mut b = BytesMut::new();
    frame::encode_header_block(&mut b, 1, &block, false, 16_384);
    c.send(&b).await;
    let x = exchange(&mut c, &[1, 2]).await;
    assert_eq!(
        &x.sequence[..2],
        [(kind::PUSH_PROMISE, 1), (kind::HEADERS, 1)]
    );
    assert_eq!(x.bodies[&1], b"done");
    assert_eq!(x.bodies[&2], b"/early");
    drop(c);
    assert_eq!(task.await.expect("join").pushes_promised, 1);
}

/// The `h2` crate accepts the promises and reads the pushed responses.
#[tokio::test]
async fn h2_crate_client_receives_pushes() {
    for placement in [PushPlacement::BeforeHeaders, PushPlacement::AfterHeaders] {
        let (io, server) = tokio::io::duplex(1 << 16);
        let task = tokio::spawn(async move {
            rsh_http2::serve_connection(
                server,
                ConnInfo::for_test(),
                std::sync::Arc::new(pushing(placement)),
                echo_path(),
                test_env(),
            )
            .await
            .expect("persona")
        });
        let (client, connection) = h2::client::Builder::new()
            .handshake::<_, Bytes>(io)
            .await
            .expect("handshake");
        let driver = tokio::spawn(connection);
        let mut client = client.ready().await.expect("ready");
        let req = http::Request::get("http://decoy.test/index")
            .header("user-agent", "h2-crate")
            .body(())
            .expect("req");
        let (mut resp, _) = client.send_request(req, true).expect("send");
        let mut pushes = resp.push_promises();
        let mut got = Vec::new();
        while let Some(push) = pushes.push_promise().await {
            let (req, resp) = push.expect("promise").into_parts();
            assert_eq!(req.headers()["user-agent"], "h2-crate");
            let mut body = resp.await.expect("pushed response").into_body();
            let chunk = body.data().await.expect("data").expect("chunk");
            got.push((req.uri().path().to_owned(), chunk));
        }
        assert_eq!(
            got,
            [
                ("/style.css".to_owned(), Bytes::from_static(b"/style.css")),
                ("/app.js".to_owned(), Bytes::from_static(b"/app.js")),
            ]
        );
        assert_eq!(resp.await.expect("response").status(), 200);
        // Ending the client's connection task closes the transport.
        driver.abort();
        let _ = driver.await;
        assert_eq!(task.await.expect("join").pushes_promised, 2);
    }
}

/// Promises five paths one at a time with its writer.
struct FivePromises;

impl H2Handler for FivePromises {
    fn handle<'a>(&'a self, _: &'a ConnInfo, _: H2Request) -> BoxFuture<'a, ResponsePlan> {
        Box::pin(async { ResponsePlan::Respond(Response::new(200)) })
    }

    fn stream_request(&self, _: &ConnInfo, _: &H2Request) -> bool {
        true
    }

    fn handle_stream<'a>(
        &'a self,
        _: &'a ConnInfo,
        s: StreamingRequest,
    ) -> BoxFuture<'a, ResponsePlan> {
        Box::pin(async move {
            let w = s.writer;
            for path in ["/a", "/b", "/c", "/d", "/e"] {
                let _ = w.promise(PushPromiseSpec::get(path));
            }
            let _ = w.headers(200, vec![], false);
            let _ = w.data(Bytes::from_static(b"done"), true).await;
            ResponsePlan::NoResponse
        })
    }
}

#[tokio::test]
async fn the_per_response_cap_holds_across_separate_promises() {
    let mut p = pushing(PushPlacement::BeforeHeaders);
    p.push.as_mut().expect("push").rules.clear();
    let (io, server) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(async move {
        rsh_http2::serve_connection(
            server,
            ConnInfo::for_test(),
            std::sync::Arc::new(p),
            std::sync::Arc::new(FivePromises),
            std::sync::Arc::new(rsh_base::SystemEnv::new()),
        )
        .await
        .expect("served")
    });
    let mut c = RawClient::new(io);
    c.handshake().await;
    // A body that is still to come makes the request a streamed one.
    let block = c.block(&[
        (":method", "POST"),
        (":scheme", "http"),
        (":authority", "decoy.test"),
        (":path", "/"),
    ]);
    let mut b = BytesMut::new();
    frame::encode_header_block(&mut b, 1, &block, false, 16_384);
    c.send(&b).await;
    let x = exchange(&mut c, &[1]).await;
    assert_eq!(x.promises.len(), 3, "{:?}", x.promises);
    drop(c);
    task.await.expect("join");
}
