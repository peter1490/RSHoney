//! The probes: what the client says to find out how a server behaves. Each runs on its own
//! TLS connection. `large`, `medium` and `small` are the paths of static files larger than
//! the flow-control windows (see `h2observe site`).

use bytes::BytesMut;
use rsh_http2::SettingEntry;
use rsh_http2::frame::{self, ErrorCode, FrameHeader, PREFACE, SettingId};

use super::client::encode_block;
use super::model::{Act, FloodKind, Until};

/// Static files the probes ask for beside the site's own.
pub const LARGE: &str = "/h2-200k.bin";
pub const MEDIUM: &str = "/h2-40k.bin";
pub const SMALL: &str = "/h2-20k.bin";
/// Larger than what the sockets on the way hold, so that its download waits for a client
/// that does not read.
pub const HUGE: &str = "/h2-7m.bin";
/// Their sizes; the content is [`site_file`].
pub const SITE_FILES: [(&str, usize); 4] = [
    ("h2-7m.bin", 7_000_000),
    ("h2-200k.bin", 200_000),
    ("h2-40k.bin", 40_000),
    ("h2-20k.bin", 20_000),
];

/// The content of a generated site file of `len` bytes.
pub fn site_file(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + 7) % 251) as u8).collect()
}

/// A probe before it is run.
pub struct Probe {
    pub id: String,
    pub what: String,
    pub script: Vec<Act>,
    pub slow: bool,
    pub compact: bool,
}

const T: u64 = 15_000;

struct B {
    authority: String,
    script: Vec<Act>,
}

fn raw_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = BytesMut::new();
    FrameHeader {
        length: payload.len() as u32,
        kind,
        flags,
        stream_id: stream & 0x7fff_ffff,
        reserved: stream & 0x8000_0000 != 0,
    }
    .encode(&mut out);
    out.extend_from_slice(payload);
    out.to_vec()
}

fn settings_frame(params: &[(SettingId, u32)]) -> Vec<u8> {
    let params: Vec<SettingEntry> = params
        .iter()
        .map(|&(id, value)| SettingEntry { id, value })
        .collect();
    let mut out = BytesMut::new();
    frame::encode_settings(&mut out, false, &params);
    out.to_vec()
}

fn settings_ack() -> Vec<u8> {
    let mut out = BytesMut::new();
    frame::encode_settings(&mut out, true, &[]);
    out.to_vec()
}

fn window_update(stream: u32, inc: u32) -> Vec<u8> {
    raw_frame(8, 0, stream, &inc.to_be_bytes())
}

fn ping(opaque: u64) -> Vec<u8> {
    let mut out = BytesMut::new();
    frame::encode_ping(&mut out, false, opaque.to_be_bytes());
    out.to_vec()
}

fn pong_of(opaque: u64) -> Until {
    Until::Pong {
        opaque: hex::encode(opaque.to_be_bytes()),
    }
}

fn goaway(last: u32, code: ErrorCode) -> Vec<u8> {
    let mut out = BytesMut::new();
    frame::encode_goaway(&mut out, last, code, b"", 16_384);
    out.to_vec()
}

fn data(stream: u32, payload: &[u8], end: bool) -> Vec<u8> {
    raw_frame(0, u8::from(end), stream, payload)
}

fn priority(stream: u32, dep: u32, exclusive: bool, weight: u8) -> Vec<u8> {
    let mut p = (dep | if exclusive { 0x8000_0000 } else { 0 })
        .to_be_bytes()
        .to_vec();
    p.push(weight);
    raw_frame(2, 0, stream, &p)
}

fn headers_frame(stream: u32, block: &[u8], end_stream: bool) -> Vec<u8> {
    let mut out = BytesMut::new();
    frame::encode_header_block(&mut out, stream, block, end_stream, 16_384);
    out.to_vec()
}

fn pairs<'a>(v: &'a [(&'a str, &'a str)]) -> Vec<(&'a [u8], &'a [u8])> {
    v.iter()
        .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
        .collect()
}

impl B {
    fn new(authority: &str) -> Self {
        B {
            authority: authority.to_string(),
            script: Vec::new(),
        }
    }

    fn send(mut self, label: &str, bytes: Vec<u8>) -> Self {
        self.script.push(Act::Send {
            label: label.into(),
            hex: hex::encode(bytes),
        });
        self
    }

    fn wait(mut self, until: Until, timeout_ms: u64) -> Self {
        self.script.push(Act::Wait { until, timeout_ms });
        self
    }

    fn quiet(self, ms: u64) -> Self {
        self.wait(Until::Quiet { ms }, T)
    }

    fn closed(self) -> Self {
        self.wait(Until::Closed, 5_000)
    }

    fn ended(self, streams: &[u32]) -> Self {
        self.wait(
            Until::Ended {
                streams: streams.to_vec(),
            },
            T,
        )
    }

    /// Preface and SETTINGS, the server's SETTINGS and ACK, then our ACK.
    fn open_with(self, params: &[(SettingId, u32)], connection_window: Option<u32>) -> Self {
        let mut first = PREFACE.to_vec();
        first.extend(settings_frame(params));
        if let Some(w) = connection_window {
            first.extend(window_update(0, w));
        }
        self.send("preface+SETTINGS", first)
            .wait(Until::Acked, T)
            .send("SETTINGS ack", settings_ack())
            .quiet(200)
    }

    fn open(self) -> Self {
        self.open_with(&[], None)
    }

    /// The request fields `:method`, `:scheme`, `:authority`, `:path`, then `extra`.
    fn request_block(&self, method: &str, path: &str, extra: &[(&str, &str)]) -> Vec<u8> {
        let authority = self.authority.clone();
        let mut fields: Vec<(&str, &str)> = vec![
            (":method", method),
            (":scheme", "https"),
            (":authority", &authority),
            (":path", path),
        ];
        fields.extend_from_slice(extra);
        encode_block(&pairs(&fields))
    }

    fn request(&self, stream: u32, method: &str, path: &str, extra: &[(&str, &str)]) -> Vec<u8> {
        headers_frame(stream, &self.request_block(method, path, extra), true)
    }

    fn get(&self, stream: u32, path: &str) -> Vec<u8> {
        self.request(stream, "GET", path, &[])
    }

    /// A raw header list, sent as given.
    fn raw_headers(&self, stream: u32, fields: &[(&str, &str)], end: bool) -> Vec<u8> {
        headers_frame(stream, &encode_block(&pairs(fields)), end)
    }

    fn stall(mut self, ms: u64) -> Self {
        self.script.push(Act::Stall { ms });
        self
    }

    fn do_get(self, stream: u32, path: &str) -> Self {
        let f = self.get(stream, path);
        self.send(&format!("GET {path}"), f).ended(&[stream])
    }

    fn do_request(self, stream: u32, method: &str, path: &str, extra: &[(&str, &str)]) -> Self {
        let f = self.request(stream, method, path, extra);
        self.send(&format!("{method} {path}"), f).ended(&[stream])
    }

    /// Sends `bytes`, then a PING as a separate record to learn whether the connection is
    /// still alive, and waits for its answer or the close.
    fn probe_then_ping(self, label: &str, bytes: Vec<u8>) -> Self {
        self.send(label, bytes)
            .quiet(250)
            .send("PING", ping(0x70))
            .wait(pong_of(0x70), 5_000)
    }

    fn done(self, id: &'static str, what: &'static str) -> Probe {
        Probe {
            id: id.to_string(),
            what: what.to_string(),
            script: self.script,
            slow: false,
            compact: false,
        }
    }

    fn slow(self, id: &'static str, what: &'static str) -> Probe {
        Probe {
            slow: true,
            ..self.done(id, what)
        }
    }

    fn compact(self, id: &'static str, what: &'static str) -> Probe {
        Probe {
            compact: true,
            ..self.done(id, what)
        }
    }

    fn flood(mut self, label: &str, kind: FloodKind, count: u32, per_record: u32) -> Self {
        self.script.push(Act::Flood {
            label: label.into(),
            kind,
            count,
            per_record,
        });
        self
    }

    fn cancel_each(mut self, path: &str, count: u32, gap_ms: u64) -> Self {
        self.script.push(Act::CancelEach {
            label: format!("{count} GETs of {path}, each cancelled"),
            path: path.into(),
            first_stream: 1,
            count,
            gap_ms,
        });
        self
    }

    fn pinged(mut self, every_ms: u64, timeout_ms: u64) -> Self {
        self.script.push(Act::Pinged {
            label: "PINGs".into(),
            every_ms,
            timeout_ms,
        });
        self
    }

    fn after_flood(self) -> Self {
        self.quiet(500)
            .send("PING", ping(0x71))
            .wait(pong_of(0x71), 20_000)
    }

    fn close_write(mut self) -> Self {
        self.script.push(Act::CloseWrite);
        self
    }
}

/// Extra fields whose names and values bring a `GET /` to `total` bytes of names and values.
fn total_fields(authority: &str, total: usize) -> Vec<(String, String)> {
    let base = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", authority),
        (":path", "/"),
    ]
    .iter()
    .map(|(n, v)| n.len() + v.len())
    .sum::<usize>();
    let mut left = total.saturating_sub(base);
    let mut out = Vec::new();
    for i in 0.. {
        let name = format!("x{i}");
        if left <= name.len() {
            break;
        }
        let len = (left - name.len()).min(8000);
        left -= name.len() + len;
        out.push((name, "a".repeat(len)));
    }
    out
}

/// Every probe, for `authority`.
pub fn probes(authority: &str) -> Vec<Probe> {
    let b = || B::new(authority);
    let big_window = [(SettingId::INITIAL_WINDOW_SIZE, 1 << 30)];
    let browser = [
        (SettingId::HEADER_TABLE_SIZE, 65_536),
        (SettingId::ENABLE_PUSH, 0),
        (SettingId::INITIAL_WINDOW_SIZE, 6_291_456),
        (SettingId::MAX_HEADER_LIST_SIZE, 262_144),
    ];
    // ---- Connection start ----
    let mut p: Vec<Probe> = vec![
        b().quiet(1500)
            .done("connect-silent", "TLS handshake, then nothing for 1.5 s"),
    ];
    p.push(
        b().send("preface", PREFACE.to_vec())
            .quiet(800)
            .send("SETTINGS", settings_frame(&[]))
            .wait(Until::Acked, T)
            .send("SETTINGS ack", settings_ack())
            .quiet(400)
            .done(
                "preface-then-settings",
                "client preface and SETTINGS in two records",
            ),
    );
    p.push(
        b().open()
            .do_get(1, "/")
            .done("get-root", "GET / with empty client SETTINGS"),
    );
    p.push(
        b().open_with(&browser, Some(15_663_105))
            .do_get(1, "/")
            .do_get(3, "/about.html")
            .done(
                "get-browser-settings",
                "browser-like SETTINGS and connection window, two requests",
            ),
    );
    p.push(
        b().open()
            .do_get(1, "/")
            .do_get(3, "/about.html")
            .do_get(5, "/")
            .done(
                "get-three",
                "three requests on one connection (dynamic table use)",
            ),
    );
    for (id, table) in [
        ("get-table-0", 0u32),
        ("get-table-100", 100),
        ("get-table-4096", 4096),
    ] {
        p.push(
            b().open_with(&[(SettingId::HEADER_TABLE_SIZE, table)], None)
                .do_get(1, "/")
                .do_get(3, "/")
                .done(id, "client SETTINGS_HEADER_TABLE_SIZE, two requests"),
        );
    }
    p.push(
        b().open()
            .do_get(1, "/")
            .send(
                "SETTINGS table 0",
                settings_frame(&[(SettingId::HEADER_TABLE_SIZE, 0)]),
            )
            .wait(Until::Acked, T)
            .do_get(3, "/")
            .send(
                "SETTINGS table 4096",
                settings_frame(&[(SettingId::HEADER_TABLE_SIZE, 4096)]),
            )
            .wait(Until::Acked, T)
            .do_get(5, "/")
            .done("table-size-change", "table size lowered, then restored"),
    );
    p.push(
        b().open()
            .send(
                "two SETTINGS",
                [settings_frame(&[]), settings_frame(&[])].concat(),
            )
            .wait(Until::Acked, T)
            .done("settings-twice", "two SETTINGS frames in one record"),
    );
    p.push(
        b().open_with(&[(SettingId(0x99), 7), (SettingId::ENABLE_PUSH, 1)], None)
            .do_get(1, "/")
            .done(
                "settings-unknown-id",
                "an unknown setting and ENABLE_PUSH=1",
            ),
    );

    // ---- DATA framing and flow control ----
    p.push(
        b().open_with(&big_window, Some(1 << 30))
            .do_get(1, LARGE)
            .done("data-large", "a 200000-byte file, windows never in the way"),
    );
    p.push(
        b().open_with(
            &[
                (SettingId::INITIAL_WINDOW_SIZE, 1 << 30),
                (SettingId::MAX_FRAME_SIZE, 1 << 20),
            ],
            Some(1 << 30),
        )
        .do_get(1, LARGE)
        .done(
            "data-large-max-frame",
            "the same with SETTINGS_MAX_FRAME_SIZE 1 MiB",
        ),
    );
    p.push(
        b().open_with(&big_window, Some(1 << 30))
            .do_get(1, MEDIUM)
            .do_get(3, SMALL)
            .done("data-medium-small", "40000 then 20000 bytes"),
    );
    {
        let x = b().open_with(&big_window, Some(1 << 30));
        let both = [x.get(1, LARGE), x.get(3, LARGE), x.get(5, SMALL)].concat();
        p.push(
            x.send("three GETs", both)
                .ended(&[1, 3, 5])
                .done("data-concurrent", "three responses at once in one record"),
        );
    }
    {
        let x = b().open_with(&[(SettingId::INITIAL_WINDOW_SIZE, 100)], None);
        let get = x.get(1, "/");
        p.push(
            x.send("GET /", get)
                .quiet(800)
                .send("WINDOW_UPDATE 500", window_update(1, 500))
                .quiet(800)
                .send("WINDOW_UPDATE 2000", window_update(1, 2000))
                .ended(&[1])
                .done(
                    "window-stream-small",
                    "a stream window of 100 bytes, opened in steps",
                ),
        );
    }
    {
        let x = b().open_with(&[(SettingId::INITIAL_WINDOW_SIZE, 0)], None);
        let get = x.get(1, "/");
        p.push(
            x.send("GET /", get)
                .quiet(1000)
                .send(
                    "SETTINGS window 65535",
                    settings_frame(&[(SettingId::INITIAL_WINDOW_SIZE, 65_535)]),
                )
                .ended(&[1])
                .done(
                    "window-stream-zero",
                    "a zero stream window, then opened by SETTINGS",
                ),
        );
    }
    {
        let x = b().open_with(&big_window, None);
        let get = x.get(1, LARGE);
        p.push(
            x.send("GET large", get)
                .quiet(800)
                .send("WINDOW_UPDATE conn 100000", window_update(0, 100_000))
                .quiet(800)
                .send("WINDOW_UPDATE conn 100000", window_update(0, 100_000))
                .ended(&[1])
                .done("window-connection", "only the connection window closes"),
        );
    }
    {
        let x = b().open();
        let get = x.get(1, LARGE);
        p.push(
            x.send("GET large", get)
                .quiet(800)
                .send(
                    "WINDOW_UPDATE both",
                    [window_update(1, 70_000), window_update(0, 70_000)].concat(),
                )
                .quiet(800)
                .send(
                    "WINDOW_UPDATE both",
                    [window_update(1, 100_000), window_update(0, 100_000)].concat(),
                )
                .ended(&[1])
                .done("window-default", "default windows, refilled twice"),
        );
    }

    // ---- Priority ----
    for (id, what, frames) in [
        (
            "priority-weights",
            "two large responses, the second with weight 256",
            [(1u32, 0u32, false, 0u8), (3, 0, false, 255)],
        ),
        (
            "priority-dependency",
            "stream 3 depends exclusively on stream 1",
            [(1, 0, false, 15), (3, 1, true, 15)],
        ),
    ] {
        let x = b().open_with(&big_window, Some(1 << 30));
        let mut out = Vec::new();
        for (stream, dep, exclusive, weight) in frames {
            let block = x.request_block("GET", LARGE, &[]);
            let mut payload = (dep | if exclusive { 0x8000_0000 } else { 0 })
                .to_be_bytes()
                .to_vec();
            payload.push(weight);
            payload.extend(block);
            out.extend(raw_frame(1, 0x25, stream, &payload));
        }
        p.push(x.send("two GETs", out).ended(&[1, 3]).done(id, what));
    }
    {
        let x = b().open_with(&big_window, Some(1 << 30));
        let both = [
            x.request(1, "GET", LARGE, &[("priority", "u=7")]),
            x.request(3, "GET", LARGE, &[("priority", "u=0")]),
        ]
        .concat();
        p.push(
            x.send("two GETs", both)
                .ended(&[1, 3])
                .done("priority-header-rfc9218", "priority: u=7 then u=0"),
        );
    }
    {
        let x = b().open();
        let get = x.get(1, "/");
        p.push(
            x.send("PRIORITY idle stream", priority(5, 0, false, 10))
                .quiet(200)
                .send("GET /", get)
                .ended(&[1])
                .done(
                    "priority-idle-stream",
                    "PRIORITY on an idle stream, then a request",
                ),
        );
    }

    // ---- Methods, statuses, conditionals, ranges ----
    for (id, what, method, path, extra) in [
        ("head-root", "HEAD /", "HEAD", "/", &[][..]),
        ("head-404", "HEAD of a missing path", "HEAD", "/nope", &[]),
        ("get-404", "GET of a missing path", "GET", "/nope", &[]),
        (
            "get-forbidden",
            "GET of a directory without index",
            "GET",
            "/assets/",
            &[],
        ),
        (
            "get-autoindex",
            "a generated directory listing",
            "GET",
            "/downloads/",
            &[],
        ),
        (
            "redirect-dir",
            "a directory without its slash",
            "GET",
            "/docs",
            &[],
        ),
        ("options-root", "OPTIONS /", "OPTIONS", "/", &[]),
        ("options-star", "OPTIONS *", "OPTIONS", "*", &[]),
        (
            "post-empty",
            "POST without a body",
            "POST",
            "/",
            &[("content-length", "0")],
        ),
        ("put-root", "PUT /", "PUT", "/", &[]),
        ("delete-root", "DELETE /", "DELETE", "/", &[]),
        ("unknown-method", "method FOO", "FOO", "/", &[]),
        ("trace-root", "TRACE /", "TRACE", "/", &[]),
        (
            "range-first",
            "bytes=0-9",
            "GET",
            "/",
            &[("range", "bytes=0-9")],
        ),
        (
            "range-suffix",
            "bytes=-10",
            "GET",
            "/",
            &[("range", "bytes=-10")],
        ),
        (
            "range-multi",
            "two ranges",
            "GET",
            "/",
            &[("range", "bytes=0-9,20-29")],
        ),
        (
            "range-unsatisfiable",
            "a range past the end",
            "GET",
            "/",
            &[("range", "bytes=5000-")],
        ),
        (
            "if-match-wrong",
            "If-Match that does not match",
            "GET",
            "/",
            &[("if-match", "\"x\"")],
        ),
        (
            "accept-gzip",
            "Accept-Encoding: gzip",
            "GET",
            "/",
            &[("accept-encoding", "gzip, deflate, br")],
        ),
        (
            "host-and-authority",
            "a host field equal to :authority",
            "GET",
            "/",
            &[("host", "www.northwind-trading.example")],
        ),
    ] {
        p.push(b().open().do_request(1, method, path, extra).done(id, what));
    }
    for (id, what, header, from) in [
        (
            "conditional-etag",
            "If-None-Match with the ETag sent before",
            "if-none-match",
            "etag",
        ),
        (
            "conditional-since",
            "If-Modified-Since with the date sent before",
            "if-modified-since",
            "last-modified",
        ),
    ] {
        let mut x = b().open().do_get(1, "/");
        x.script.push(Act::Conditional {
            label: format!("GET / {header}"),
            stream: 3,
            path: "/".into(),
            header: header.into(),
            from_stream: 1,
            from_field: from.into(),
        });
        p.push(x.ended(&[3]).done(id, what));
    }
    {
        let x = b().open();
        let long = format!("/docs?q={}", "a".repeat(5000));
        p.push(x.do_get(1, &long).done(
            "redirect-long-query",
            "a redirect whose Location is over 5 kB",
        ));
    }
    p.push(
        b().open()
            .do_get(1, "/robots.txt")
            .done("get-robots", "GET /robots.txt"),
    );

    // ---- Request bodies ----
    {
        let x = b().open();
        let block = x.request_block("POST", "/", &[("content-length", "5")]);
        p.push(
            x.send("POST", headers_frame(1, &block, false))
                .quiet(200)
                .send("DATA", data(1, b"hello", true))
                .ended(&[1])
                .quiet(500)
                .done("post-body", "POST with a 5-byte body"),
        );
    }
    {
        let x = b().open();
        let block = x.request_block("POST", "/", &[("content-length", "60000")]);
        let mut y = x.send("POST", headers_frame(1, &block, false)).quiet(500);
        for i in 0..4 {
            y = y
                .send("DATA 15000", data(1, &[b'a'; 15_000], i == 3))
                .quiet(300);
        }
        p.push(
            y.quiet(1000)
                .done("post-body-60000", "a 60000-byte body in four frames"),
        );
    }
    {
        let x = b().open();
        let block = x.request_block("POST", "/", &[]);
        let mut y = x.send("POST", headers_frame(1, &block, false)).quiet(500);
        for _ in 0..8 {
            y = y
                .send("DATA 16000", data(1, &[b'a'; 16_000], false))
                .quiet(150);
        }
        p.push(y.send("DATA end", data(1, b"x", true)).quiet(1000).done(
            "post-body-unlengthed",
            "128000 bytes without content-length",
        ));
    }
    {
        let x = b().open();
        let block = x.request_block("POST", "/", &[("content-length", "2000000")]);
        p.push(
            x.send("POST 2 MB", headers_frame(1, &block, false))
                .quiet(1500)
                .send("PING", ping(0x72))
                .wait(pong_of(0x72), 5_000)
                .done(
                    "post-too-large",
                    "content-length above the body limit, no body sent",
                ),
        );
    }

    // ---- PING ----
    p.push(
        b().open()
            .send("PING", ping(0x1122_3344))
            .wait(pong_of(0x1122_3344), T)
            .done("ping", "one PING"),
    );
    p.push(
        b().open()
            .send("PING ACK unsolicited", raw_frame(6, 1, 0, &[9; 8]))
            .send("PING", ping(5))
            .wait(pong_of(5), T)
            .done("ping-unsolicited-ack", "a PING ACK nobody asked for"),
    );
    p.push(
        b().open()
            .send("three PINGs", [ping(1), ping(2), ping(3)].concat())
            .wait(pong_of(3), T)
            .done("ping-three", "three PINGs in one record"),
    );

    // ---- Protocol errors on an open connection ----
    let block_get = |x: &B| x.request_block("GET", "/", &[]);
    let mut err = |id: &'static str, what: &'static str, frames: Vec<u8>| {
        p.push(b().open().probe_then_ping(what, frames).done(id, what));
    };
    err("ping-short", "PING of 7 bytes", raw_frame(6, 0, 0, &[0; 7]));
    err(
        "ping-stream-1",
        "PING on stream 1",
        raw_frame(6, 0, 1, &[0; 8]),
    );
    err(
        "settings-length-5",
        "SETTINGS of 5 bytes",
        raw_frame(4, 0, 0, &[0; 5]),
    );
    err(
        "settings-ack-payload",
        "SETTINGS ACK with a payload",
        raw_frame(4, 1, 0, &[0; 6]),
    );
    err(
        "settings-stream-1",
        "SETTINGS on stream 1",
        raw_frame(4, 0, 1, &[]),
    );
    err(
        "settings-push-2",
        "ENABLE_PUSH = 2",
        settings_frame(&[(SettingId::ENABLE_PUSH, 2)]),
    );
    err(
        "settings-window-2g",
        "INITIAL_WINDOW_SIZE = 2^31",
        settings_frame(&[(SettingId::INITIAL_WINDOW_SIZE, 0x8000_0000)]),
    );
    err(
        "settings-frame-low",
        "MAX_FRAME_SIZE = 100",
        settings_frame(&[(SettingId::MAX_FRAME_SIZE, 100)]),
    );
    err(
        "settings-frame-high",
        "MAX_FRAME_SIZE = 2^24",
        settings_frame(&[(SettingId::MAX_FRAME_SIZE, 1 << 24)]),
    );
    err(
        "wu-zero-connection",
        "connection WINDOW_UPDATE of 0",
        window_update(0, 0),
    );
    err(
        "wu-short",
        "WINDOW_UPDATE of 3 bytes",
        raw_frame(8, 0, 0, &[0, 0, 1]),
    );
    err(
        "wu-overflow-connection",
        "connection window above 2^31-1",
        window_update(0, 0x7fff_ffff),
    );
    err(
        "wu-idle",
        "WINDOW_UPDATE on an idle stream",
        window_update(7, 1),
    );
    err(
        "rst-idle",
        "RST_STREAM on an idle stream",
        raw_frame(3, 0, 7, &[0, 0, 0, 8]),
    );
    err(
        "rst-stream-0",
        "RST_STREAM on stream 0",
        raw_frame(3, 0, 0, &[0, 0, 0, 8]),
    );
    err("data-stream-0", "DATA on stream 0", data(0, b"x", false));
    err("data-idle", "DATA on an idle stream", data(5, b"x", false));
    err(
        "data-bad-padding",
        "DATA with pad length past the payload",
        raw_frame(0, 8, 1, &[9, 0]),
    );
    err(
        "headers-stream-0",
        "HEADERS on stream 0",
        raw_frame(1, 5, 0, &[0x82]),
    );
    {
        let x = b();
        err(
            "headers-even-stream",
            "HEADERS on stream 2",
            headers_frame(2, &block_get(&x), true),
        );
        err(
            "headers-bad-padding",
            "HEADERS with pad length past the payload",
            raw_frame(1, 0x0d, 1, &[200, 0x82]),
        );
        let mut p5 = 5u32.to_be_bytes().to_vec();
        p5.push(15);
        p5.extend(block_get(&x));
        err(
            "headers-self-dependency",
            "HEADERS depending on itself",
            raw_frame(1, 0x25, 5, &p5),
        );
        err(
            "push-promise-client",
            "PUSH_PROMISE from the client",
            raw_frame(5, 4, 1, &[0, 0, 0, 2, 0x82]),
        );
    }
    err(
        "priority-self-dependency",
        "PRIORITY depending on itself",
        priority(3, 3, false, 1),
    );
    err(
        "priority-short",
        "PRIORITY of 4 bytes",
        raw_frame(2, 0, 3, &[0; 4]),
    );
    err(
        "priority-stream-0",
        "PRIORITY on stream 0",
        priority(0, 0, false, 1),
    );
    err(
        "continuation-alone",
        "CONTINUATION with no header block",
        raw_frame(9, 4, 1, &[0x82]),
    );
    err(
        "goaway-short",
        "GOAWAY of 4 bytes",
        raw_frame(7, 0, 0, &[0; 4]),
    );
    err(
        "goaway-stream-1",
        "GOAWAY on stream 1",
        raw_frame(7, 0, 1, &[0; 8]),
    );
    err(
        "unknown-frame",
        "a frame of type 0xfa",
        raw_frame(0xfa, 0, 0, b"x"),
    );
    err(
        "unknown-frame-idle-stream",
        "type 0xfa on an idle stream",
        raw_frame(0xfa, 0, 5, b"x"),
    );
    err(
        "reserved-bit",
        "PING with the reserved stream bit",
        raw_frame(6, 0, 0x8000_0000, &[1; 8]),
    );
    err(
        "frame-over-16k",
        "an unknown frame of 16385 bytes",
        raw_frame(0xfa, 0, 0, &[0; 16_385]),
    );
    {
        // HPACK errors: a HEADERS frame with END_HEADERS and END_STREAM.
        let hp = |block: &[u8]| raw_frame(1, 5, 1, block);
        err("hpack-index-0", "indexed field 0", hp(&[0x80]));
        err(
            "hpack-index-range",
            "index past both tables",
            hp(&[0xff, 0x20]),
        );
        err(
            "hpack-huffman-eos",
            "Huffman data holding EOS",
            hp(&[0x82, 0x86, 0x84, 0x41, 0x84, 0xff, 0xff, 0xff, 0xff]),
        );
        err(
            "hpack-huffman-padding",
            "Huffman padding over 7 bits",
            hp(&[0x82, 0x86, 0x84, 0x41, 0x82, 0x1f, 0xff]),
        );
        err(
            "hpack-size-update-large",
            "table size update above the setting",
            hp(&[0x3f, 0xe2, 0x1f, 0x82, 0x86, 0x84]),
        );
        err(
            "hpack-size-update-late",
            "table size update after a field",
            hp(&[0x82, 0x20, 0x86, 0x84, 0x41, 0x01, b'a']),
        );
        err(
            "hpack-truncated",
            "a string past the block end",
            hp(&[0x40, 0x0a, b'a']),
        );
        err("hpack-empty-block", "an empty header block", hp(&[]));
    }

    // Errors that need a request in progress.
    {
        let open_post = |x: &B| headers_frame(1, &x.request_block("POST", "/", &[]), false);
        let mut on_post = |id: &'static str, what: &'static str, frames: Vec<u8>| {
            let x = b().open();
            let post = open_post(&x);
            p.push(
                x.send("POST, no END_STREAM", post)
                    .quiet(400)
                    .probe_then_ping(what, frames)
                    .done(id, what),
            );
        };
        on_post(
            "wu-zero-stream",
            "stream WINDOW_UPDATE of 0",
            window_update(1, 0),
        );
        on_post(
            "wu-overflow-stream",
            "stream window above 2^31-1",
            [window_update(1, 0x7fff_ffff), window_update(1, 0x7fff_ffff)].concat(),
        );
        on_post(
            "rst-open-stream",
            "RST_STREAM of the request",
            raw_frame(3, 0, 1, &[0, 0, 0, 8]),
        );
        on_post(
            "data-padded",
            "padded DATA ending the request",
            raw_frame(0, 9, 1, &[3, b'h', b'i', 0, 0, 0]),
        );
        on_post(
            "trailers-no-end-stream",
            "a second header block without END_STREAM",
            headers_frame(1, &encode_block(&[(b"x-trailer", b"1")]), false),
        );
        on_post(
            "trailers-pseudo",
            "trailers with a pseudo-header",
            headers_frame(1, &encode_block(&[(b":path", b"/")]), true),
        );
        on_post(
            "trailers-ok",
            "trailers",
            headers_frame(1, &encode_block(&[(b"x-trailer", b"1")]), true),
        );
    }
    {
        let x = b().open();
        let get = x.get(1, "/");
        p.push(
            x.send("GET /", get)
                .ended(&[1])
                .probe_then_ping("DATA after END_STREAM", data(1, b"x", false))
                .done("data-closed-stream", "DATA on a finished stream"),
        );
        let x = b().open();
        let get = [x.get(1, "/"), data(1, b"x", false)].concat();
        p.push(x.probe_then_ping("GET and DATA at once", get).done(
            "data-half-closed",
            "DATA right behind a request that ended the stream",
        ));
        let x = b().open();
        let get = x.get(1, "/");
        let again = x.get(1, "/");
        p.push(
            x.send("GET /", get)
                .ended(&[1])
                .probe_then_ping("same stream id again", again)
                .done(
                    "headers-reuse-stream",
                    "a second request on a used stream id",
                ),
        );
        let x = b().open();
        let get = x.get(5, "/");
        let lower = x.get(3, "/");
        p.push(
            x.send("GET / on 5", get)
                .ended(&[5])
                .probe_then_ping("GET / on 3", lower)
                .done("headers-lower-stream", "a stream id below the previous one"),
        );
        let x = b().open();
        let get = x.get(1, "/");
        p.push(
            x.send("GET /", get)
                .ended(&[1])
                .probe_then_ping("WINDOW_UPDATE on it", window_update(1, 1))
                .done("wu-closed-stream", "WINDOW_UPDATE on a finished stream"),
        );
        let x = b().open();
        let get = x.get(1, "/");
        p.push(
            x.send("GET /", get)
                .ended(&[1])
                .probe_then_ping("RST_STREAM on it", raw_frame(3, 0, 1, &[0, 0, 0, 8]))
                .done("rst-closed-stream", "RST_STREAM on a finished stream"),
        );
    }

    // ---- CONTINUATION ----
    {
        let x = b().open();
        let block = x.request_block("GET", "/", &[]);
        let third = block.len() / 3;
        let frames = [
            raw_frame(1, 1, 1, &block[..third]),
            raw_frame(9, 0, 1, &block[third..2 * third]),
            raw_frame(9, 4, 1, &block[2 * third..]),
        ]
        .concat();
        p.push(
            x.send("split header block", frames)
                .ended(&[1])
                .done("continuation-split", "a header block over three frames"),
        );
        let x = b().open();
        let block = x.request_block("GET", "/", &[]);
        let frames = [raw_frame(1, 1, 1, &block), ping(9)].concat();
        p.push(x.probe_then_ping("HEADERS then PING", frames).done(
            "continuation-interrupted",
            "PING inside an open header block",
        ));
        let x = b().open();
        let block = x.request_block("GET", "/", &[]);
        let frames = [raw_frame(1, 1, 1, &block), raw_frame(9, 4, 3, &[0x82])].concat();
        p.push(
            x.probe_then_ping("CONTINUATION of another stream", frames)
                .done(
                    "continuation-other-stream",
                    "CONTINUATION on another stream",
                ),
        );
    }

    // ---- Request semantics ----
    {
        let a = authority;
        let base: [(&str, &str); 4] = [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", a),
            (":path", "/"),
        ];
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut f = base.to_vec();
            f.extend_from_slice(extra);
            f
        };
        let without = |name: &str| {
            base.iter()
                .copied()
                .filter(|(n, _)| *n != name)
                .collect::<Vec<_>>()
        };
        let swap = |name: &str, value: &'static str| {
            base.iter()
                .copied()
                .map(|(n, v)| if n == name { (n, value) } else { (n, v) })
                .collect::<Vec<_>>()
        };
        let mut sem = |id: &'static str, what: &'static str, fields: Vec<(&str, &str)>| {
            let x = b().open();
            let f = x.raw_headers(1, &fields, true);
            p.push(
                x.send(what, f)
                    .wait(Until::Ended { streams: vec![1] }, 3_000)
                    .send("PING", ping(0x70))
                    .wait(pong_of(0x70), 5_000)
                    .done(id, what),
            );
        };
        sem(
            "pseudo-after-field",
            "a pseudo-header after a field",
            vec![
                (":method", "GET"),
                (":scheme", "https"),
                ("accept", "*/*"),
                (":authority", a),
                (":path", "/"),
            ],
        );
        sem(
            "pseudo-unknown",
            "an unknown pseudo-header",
            with(&[(":foo", "x")]),
        );
        sem(
            "pseudo-status",
            ":status in a request",
            with(&[(":status", "200")]),
        );
        sem(
            "pseudo-duplicate-method",
            "two :method",
            with(&[(":method", "GET")]),
        );
        sem(
            "pseudo-duplicate-path",
            "two :path",
            with(&[(":path", "/")]),
        );
        sem(
            "pseudo-duplicate-scheme",
            "two :scheme",
            with(&[(":scheme", "https")]),
        );
        sem("missing-method", "no :method", without(":method"));
        sem("missing-scheme", "no :scheme", without(":scheme"));
        sem("missing-path", "no :path", without(":path"));
        sem(
            "missing-authority",
            "no :authority and no host",
            without(":authority"),
        );
        sem("host-only", "host instead of :authority", {
            let mut f = without(":authority");
            f.push(("host", a));
            f
        });
        sem(
            "host-differs",
            "host different from :authority",
            with(&[("host", "other.example")]),
        );
        sem("path-empty", "an empty :path", swap(":path", ""));
        sem(
            "path-relative",
            ":path without a slash",
            swap(":path", "index.html"),
        );
        sem("path-space", "a space in :path", swap(":path", "/a b"));
        sem("method-empty", "an empty :method", swap(":method", ""));
        sem("method-lowercase", "method get", swap(":method", "get"));
        sem("scheme-ftp", ":scheme ftp", swap(":scheme", "ftp"));
        sem(
            "authority-bad",
            "a space in :authority",
            swap(":authority", "a b"),
        );
        sem(
            "name-uppercase",
            "an uppercase field name",
            with(&[("X-Test", "1")]),
        );
        sem(
            "name-space",
            "a space in a field name",
            with(&[("x test", "1")]),
        );
        sem(
            "name-colon",
            "a colon in a field name",
            with(&[("x:test", "1")]),
        );
        sem("name-empty", "an empty field name", with(&[("", "1")]));
        sem(
            "value-crlf",
            "CR LF in a value",
            with(&[("x-test", "a\r\nb")]),
        );
        sem("value-nul", "NUL in a value", with(&[("x-test", "a\0b")]));
        sem(
            "value-leading-space",
            "a leading space",
            with(&[("x-test", " a")]),
        );
        sem(
            "connection-close",
            "connection: close",
            with(&[("connection", "close")]),
        );
        sem(
            "connection-keep-alive-field",
            "keep-alive field",
            with(&[("keep-alive", "1")]),
        );
        sem(
            "transfer-encoding",
            "transfer-encoding: chunked",
            with(&[("transfer-encoding", "chunked")]),
        );
        sem(
            "upgrade-field",
            "upgrade field",
            with(&[("upgrade", "h2c")]),
        );
        sem("te-gzip", "te: gzip", with(&[("te", "gzip")]));
        sem("te-trailers", "te: trailers", with(&[("te", "trailers")]));
        sem(
            "content-length-junk",
            "content-length: x",
            with(&[("content-length", "x")]),
        );
        sem(
            "content-length-twice",
            "two content-lengths",
            with(&[("content-length", "1"), ("content-length", "2")]),
        );
        sem(
            "content-length-no-body",
            "content-length 5 and END_STREAM",
            with(&[("content-length", "5")]),
        );
        sem(
            "connect",
            "CONNECT",
            vec![(":method", "CONNECT"), (":authority", a)],
        );
        sem("connect-protocol", "extended CONNECT", {
            let mut f = swap(":method", "CONNECT");
            f.push((":protocol", "websocket"));
            f
        });
        sem("uri-long", "a 9000-byte path", {
            let mut f = without(":path");
            f.push((
                ":path",
                Box::leak(format!("/{}", "a".repeat(9000)).into_boxed_str()),
            ));
            f
        });
    }
    {
        // Body longer than content-length.
        let x = b().open();
        let block = x.request_block("POST", "/", &[("content-length", "3")]);
        p.push(
            x.send("POST", headers_frame(1, &block, false))
                .quiet(200)
                .probe_then_ping("DATA longer than content-length", data(1, b"hello", true))
                .done("content-length-exceeded", "more DATA than content-length"),
        );
        let x = b().open();
        let block = x.request_block("POST", "/", &[("content-length", "30")]);
        p.push(
            x.send("POST", headers_frame(1, &block, false))
                .quiet(200)
                .probe_then_ping("DATA shorter than content-length", data(1, b"hello", true))
                .done("content-length-short", "less DATA than content-length"),
        );
    }

    // ---- Header list size and count ----
    // The values bracket thresholds found by hand against nginx 1.30.9; on another server
    // they only show which side of them it is on.
    for (id, what, fields_of) in [
        (
            "header-value-8192",
            "one field value of 8192 bytes",
            vec![("x-long".to_string(), "a".repeat(8192))],
        ),
        (
            "header-value-8193",
            "one field value of 8193 bytes",
            vec![("x-long".to_string(), "a".repeat(8193))],
        ),
        (
            "header-name-8193",
            "one field name of 8193 bytes",
            vec![("n".repeat(8193), "1".to_string())],
        ),
        (
            "header-total-32768",
            "names and values of 32768 bytes in all",
            total_fields(authority, 32_768),
        ),
        (
            "header-total-32769",
            "names and values of 32769 bytes in all",
            total_fields(authority, 32_769),
        ),
        (
            "header-value-65536",
            "one field value of 65536 bytes",
            vec![("x-long".to_string(), "a".repeat(65_536))],
        ),
        (
            "header-value-65537",
            "one field value of 65537 bytes",
            vec![("x-long".to_string(), "a".repeat(65_537))],
        ),
        (
            "header-line-8190",
            "a field of 8190 bytes as name, colon, space and value",
            vec![("x-long".to_string(), "a".repeat(8182))],
        ),
        (
            "header-line-8191",
            "a field of 8191 bytes as name, colon, space and value",
            vec![("x-long".to_string(), "a".repeat(8183))],
        ),
        (
            "headers-count-100",
            "100 fields besides the pseudo-headers",
            (0..100)
                .map(|i| (format!("x-h{i}"), "1".to_string()))
                .collect(),
        ),
        (
            "headers-count-101",
            "101 fields besides the pseudo-headers",
            (0..101)
                .map(|i| (format!("x-h{i}"), "1".to_string()))
                .collect(),
        ),
        (
            "headers-count-200",
            "200 fields besides the pseudo-headers",
            (0..200)
                .map(|i| (format!("x-h{i}"), "1".to_string()))
                .collect(),
        ),
        (
            "headers-count-201",
            "201 fields besides the pseudo-headers",
            (0..201)
                .map(|i| (format!("x-h{i}"), "1".to_string()))
                .collect(),
        ),
        (
            "headers-count-1000",
            "1000 fields besides the pseudo-headers",
            (0..1000)
                .map(|i| (format!("x-h{i}"), "1".to_string()))
                .collect(),
        ),
        (
            "headers-count-1001",
            "1001 fields besides the pseudo-headers",
            (0..1001)
                .map(|i| (format!("x-h{i}"), "1".to_string()))
                .collect(),
        ),
    ] {
        let x = b().open();
        let mut fields: Vec<(&str, &str)> = vec![
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", authority),
            (":path", "/"),
        ];
        fields.extend(fields_of.iter().map(|(n, v)| (n.as_str(), v.as_str())));
        let block = encode_block(&pairs(&fields));
        let mut out = BytesMut::new();
        frame::encode_header_block(&mut out, 1, &block, true, 16_000);
        p.push(
            x.send("headers", out.to_vec())
                .wait(Until::Ended { streams: vec![1] }, 3_000)
                .send("PING", ping(0x70))
                .wait(pong_of(0x70), 5_000)
                .done(id, what),
        );
    }

    for (id, what, len) in [
        ("path-8190", "a path of 8190 bytes", 8190usize),
        ("path-8191", "a path of 8191 bytes", 8191),
    ] {
        let x = b().open();
        let path = format!("/{}", "a".repeat(len - 1));
        let f = x.get(1, &path);
        p.push(
            x.send("GET long path", f)
                .wait(Until::Ended { streams: vec![1] }, 3_000)
                .send("PING", ping(0x70))
                .wait(pong_of(0x70), 5_000)
                .done(id, what),
        );
    }
    for (id, what, count) in [
        (
            "continuation-frames-8",
            "a header block with 8 CONTINUATION frames",
            8usize,
        ),
        (
            "continuation-frames-9",
            "a header block with 9 CONTINUATION frames",
            9,
        ),
    ] {
        let x = b().open();
        let block = x.request_block("GET", "/", &[]);
        let step = (block.len() / (count + 1)).max(1);
        let mut frames = raw_frame(1, 1, 1, &block[..step]);
        for i in 1..=count {
            let (end, flags) = if i == count {
                (block.len(), 4)
            } else {
                ((i + 1) * step, 0)
            };
            frames.extend(raw_frame(9, flags, 1, &block[i * step..end]));
        }
        p.push(
            x.send("split header block", frames)
                .wait(Until::Ended { streams: vec![1] }, 3_000)
                .send("PING", ping(0x70))
                .wait(pong_of(0x70), 5_000)
                .done(id, what),
        );
    }

    // ---- Limits and floods ----
    p.push(
        b().open()
            .flood(
                "open streams",
                FloodKind::OpenStreams { first_stream: 1 },
                140,
                20,
            )
            .after_flood()
            .compact("limit-open-streams", "140 requests left open"),
    );
    for (id, what, count) in [
        (
            "limit-blocked-200",
            "200 responses held by a zero window",
            200u32,
        ),
        (
            "limit-blocked-257",
            "257 responses held by a zero window",
            257,
        ),
        (
            "limit-blocked-258",
            "258 responses held by a zero window",
            258,
        ),
    ] {
        p.push(
            b().open_with(&[(SettingId::INITIAL_WINDOW_SIZE, 0)], None)
                .flood(
                    "requests",
                    FloodKind::Requests {
                        first_stream: 1,
                        path: "/robots.txt".into(),
                    },
                    count,
                    count,
                )
                .quiet(800)
                .compact(id, what),
        );
    }
    {
        // keepalive_requests and its like: batches that each wait for their answers.
        let mut x = b().open_with(&[], Some(1 << 30));
        for batch in 0..11u32 {
            let first = 1 + 200 * batch;
            x = x
                .flood(
                    "requests",
                    FloodKind::Requests {
                        first_stream: first,
                        path: "/robots.txt".into(),
                    },
                    100,
                    100,
                )
                .wait(
                    Until::Ended {
                        streams: (0..100).map(|i| first + 2 * i).collect(),
                    },
                    10_000,
                );
        }
        p.push(x.quiet(500).compact(
            "limit-requests-per-connection",
            "1100 requests, 100 at a time",
        ));
    }
    p.push(
        b().open()
            .flood(
                "requests",
                FloodKind::Requests {
                    first_stream: 1,
                    path: "/robots.txt".into(),
                },
                129,
                129,
            )
            .quiet(800)
            .compact(
                "limit-concurrent-complete",
                "129 complete requests in one record",
            ),
    );
    for (id, what, kind, count, per) in [
        (
            "flood-rapid-reset",
            "1000 streams opened and reset",
            FloodKind::RapidReset { first_stream: 1 },
            1000u32,
            1000u32,
        ),
        (
            "flood-rapid-reset-100",
            "100 streams opened and reset",
            FloodKind::RapidReset { first_stream: 1 },
            100,
            100,
        ),
        (
            "flood-rapid-reset-1001",
            "1001 streams opened and reset",
            FloodKind::RapidReset { first_stream: 1 },
            1001,
            1001,
        ),
        ("flood-ping", "10000 PINGs", FloodKind::Ping, 10_000, 100),
        (
            "flood-settings",
            "10000 empty SETTINGS",
            FloodKind::Settings,
            10_000,
            100,
        ),
        (
            "flood-priority-127",
            "127 PRIORITY frames",
            FloodKind::Priority { first_stream: 3 },
            127,
            127,
        ),
        (
            "flood-priority-128",
            "128 PRIORITY frames",
            FloodKind::Priority { first_stream: 3 },
            128,
            128,
        ),
        (
            "flood-priority",
            "10000 PRIORITY frames",
            FloodKind::Priority { first_stream: 1 },
            10_000,
            100,
        ),
        (
            "flood-window-update",
            "10000 WINDOW_UPDATEs",
            FloodKind::WindowUpdate,
            10_000,
            100,
        ),
        (
            "flood-unknown",
            "10000 unknown frames",
            FloodKind::Unknown,
            10_000,
            100,
        ),
    ] {
        p.push(
            b().open()
                .flood(what, kind, count, per)
                .after_flood()
                .compact(id, what),
        );
    }
    for (id, what, count) in [
        (
            "priority-after-request-255",
            "one request, then 255 PRIORITY frames",
            255u32,
        ),
        (
            "priority-after-request-256",
            "one request, then 256 PRIORITY frames",
            256,
        ),
    ] {
        p.push(
            b().open()
                .do_get(1, "/")
                .flood(
                    what,
                    FloodKind::Priority { first_stream: 1001 },
                    count,
                    count,
                )
                .after_flood()
                .compact(id, what),
        );
    }
    {
        let x = b().open();
        let post = headers_frame(1, &x.request_block("POST", "/", &[]), false);
        p.push(
            x.send("POST", post)
                .quiet(300)
                .flood(
                    "empty DATA",
                    FloodKind::EmptyData { stream: 1 },
                    10_000,
                    100,
                )
                .after_flood()
                .compact("flood-empty-data", "10000 empty DATA frames"),
        );
        let x = b().open();
        let start = raw_frame(1, 1, 1, &x.request_block("GET", "/", &[]));
        p.push(
            x.send("HEADERS without END_HEADERS", start)
                .flood(
                    "empty CONTINUATION",
                    FloodKind::EmptyContinuation { stream: 1 },
                    20_000,
                    100,
                )
                .quiet(800)
                .compact(
                    "flood-empty-continuation",
                    "20000 empty CONTINUATION frames",
                ),
        );
    }

    // ---- Closing ----
    p.push(
        b().open()
            .do_get(1, "/")
            .send("GOAWAY", goaway(0, ErrorCode::NO_ERROR))
            .closed()
            .done(
                "goaway-after-response",
                "client GOAWAY with nothing in progress",
            ),
    );
    {
        let x = b().open();
        let both = [x.get(1, "/"), goaway(0, ErrorCode::NO_ERROR)].concat();
        p.push(x.send("GET and GOAWAY", both).closed().done(
            "goaway-with-request",
            "client GOAWAY right behind a request",
        ));
        let x = b().open();
        let block = x.request_block("POST", "/", &[]);
        let both = [
            headers_frame(1, &block, false),
            goaway(0, ErrorCode::NO_ERROR),
        ]
        .concat();
        p.push(x.send("open POST and GOAWAY", both).quiet(1000).done(
            "goaway-with-open-stream",
            "client GOAWAY with a request unfinished",
        ));
    }
    p.push(
        b().open()
            .send("GOAWAY error", goaway(0, ErrorCode::PROTOCOL_ERROR))
            .closed()
            .done("goaway-error", "client GOAWAY with an error code"),
    );
    p.push(b().open().do_get(1, "/").close_write().closed().done(
        "close-write",
        "the client closes its sending side after a response",
    ));
    {
        let x = b().open();
        let get = x.get(1, "/");
        p.push(x.send("GET /", get).close_write().closed().done(
            "close-write-early",
            "the client closes its side right after a request",
        ));
    }

    // ---- What is not HTTP/2 ----
    p.push(
        b().send(
            "HTTP/1.1 request",
            format!("GET / HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes(),
        )
        .closed()
        .done("http1-request", "an HTTP/1.1 request over an h2 connection"),
    );
    p.push(
        b().send("garbage", vec![b'X'; 24])
            .closed()
            .done("preface-garbage", "24 bytes that are no preface"),
    );
    p.push(
        b().send(
            "wrong preface",
            b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n".to_vec(),
        )
        .closed()
        .done("preface-wrong-end", "a preface with a wrong ending"),
    );
    p.push(
        b().send("preface and PING", [PREFACE.to_vec(), ping(1)].concat())
            .closed()
            .done("first-frame-ping", "PING as the first frame"),
    );
    {
        let x = b();
        let head = x.get(1, "/");
        p.push(
            x.send("preface and HEADERS", [PREFACE.to_vec(), head].concat())
                .closed()
                .done("first-frame-headers", "HEADERS as the first frame"),
        );
    }

    // ---- Timeouts (slow) ----
    let long = |b: B, secs: u64| b.wait(Until::Closed, secs * 1000);
    p.push(long(b(), 100).slow("timeout-silent", "nothing after the TLS handshake"));
    p.push(
        long(b().send("preface", PREFACE.to_vec()), 100)
            .slow("timeout-preface-only", "preface, no SETTINGS"),
    );
    {
        let mut first = PREFACE.to_vec();
        first.extend(settings_frame(&[]));
        p.push(long(b().send("preface+SETTINGS", first), 100).slow(
            "timeout-no-settings-ack",
            "server SETTINGS never acknowledged",
        ));
    }
    p.push(long(b().open(), 100).slow("timeout-idle-new", "no request"));
    p.push(
        long(b().open().do_get(1, "/"), 100)
            .slow("timeout-idle-after-response", "idle after a response"),
    );
    {
        let x = b().open();
        let start = raw_frame(1, 1, 1, &x.request_block("GET", "/", &[]));
        p.push(
            long(x.send("HEADERS without END_HEADERS", start), 150)
                .slow("timeout-header-block", "a header block never finished"),
        );
        let x = b().open();
        let post = headers_frame(
            1,
            &x.request_block("POST", "/", &[("content-length", "10")]),
            false,
        );
        p.push(
            long(x.send("POST, no body", post), 100)
                .slow("timeout-request-body", "a body never sent"),
        );
        let x = b().open_with(&[(SettingId::INITIAL_WINDOW_SIZE, 0)], None);
        let get = x.get(1, "/");
        p.push(
            long(x.send("GET /", get), 100)
                .slow("timeout-send-stall", "a response blocked by a zero window"),
        );
        let x = b().open();
        p.push(
            long(x.send("half a frame", vec![0, 0, 8, 6]), 100)
                .slow("timeout-partial-frame", "half a frame header"),
        );
    }
    abuse_probes(&mut p, &b);
    request_probes(&mut p, &b, authority);
    idle_and_close_probes(&mut p, &b);
    connection_error_probes(&mut p, &b);
    connect_probes(&mut p, &b, authority);
    request_value_probes(&mut p, &b, authority);
    slow_input_probes(&mut p, &b);
    field_probes(&mut p, &b);
    together_probes(&mut p, &b);
    p
}

/// Locations of a copy of the reference that adds response fields to a static file (see
/// `source.yaml`): common fields of applications, other values under the same names, and
/// fields around three quarters of the dynamic table's size.
pub const FIELDS_COMMON: &str = "/fields/common";
pub const FIELDS_OTHER: &str = "/fields/other";
pub const FIELDS_LARGE: &str = "/fields/large";
pub const FIELDS_SMALL: &str = "/fields/small";

/// How a server writes fields its static files do not have, and large ones.
fn field_probes(p: &mut Vec<Probe>, b: &dyn Fn() -> B) {
    p.push(
        b().open()
            .do_get(1, FIELDS_COMMON)
            .do_get(3, FIELDS_COMMON)
            .do_get(5, FIELDS_OTHER)
            .done(
                "fields-common",
                "the fields an application adds, twice, then other values under some names",
            ),
    );
    p.push(
        b().open()
            .do_get(1, FIELDS_LARGE)
            .do_get(3, FIELDS_LARGE)
            .done(
                "fields-large",
                "entries of 3072, 3073 and 3500 bytes, twice, in a table of 4096",
            ),
    );
    for (id, what, table, path) in [
        (
            "fields-large-table-1000",
            "entries of 750 and 751 bytes, twice, in a table of 1000",
            1000,
            FIELDS_SMALL,
        ),
        (
            "fields-large-table-65536",
            "the large entries for a client that allows a table of 65536",
            65_536,
            FIELDS_LARGE,
        ),
    ] {
        p.push(
            b().open_with(&[(SettingId::HEADER_TABLE_SIZE, table)], None)
                .do_get(1, path)
                .do_get(3, path)
                .done(id, what),
        );
    }
}

/// A request, what needs an answer and the client's GOAWAY in one write, and a first fault
/// before an empty value.
fn together_probes(p: &mut Vec<Probe>, b: &dyn Fn() -> B) {
    let x = b();
    let mut first = PREFACE.to_vec();
    first.extend(settings_frame(&[]));
    first.extend(x.get(1, "/robots.txt"));
    first.extend(goaway(0, ErrorCode::NO_ERROR));
    p.push(
        x.send("preface, SETTINGS, GET, GOAWAY", first)
            .closed()
            .done(
                "goaway-with-first-request",
                "a request and GOAWAY in the write of the preface",
            ),
    );
    let x = b().open();
    let mut all = ping(0x72);
    all.extend(x.get(1, "/robots.txt"));
    all.extend(goaway(0, ErrorCode::NO_ERROR));
    p.push(x.send("PING, GET, GOAWAY", all).closed().done(
        "goaway-with-ping-request",
        "a PING, a request and GOAWAY in one write",
    ));
    // What follows, in the same write, something after which the server ends the connection.
    let x = b().open();
    let mut all = goaway(0, ErrorCode::NO_ERROR);
    all.extend(ping(0x73));
    all.extend(settings_frame(&[]));
    p.push(
        x.send("GOAWAY, PING, SETTINGS", all)
            .wait(pong_of(0x73), 3_000)
            .quiet(300)
            .done(
                "goaway-then-ping",
                "a PING and SETTINGS behind the client's GOAWAY",
            ),
    );
    let x = b().open();
    let mut block = vec![0x02, 0x00, 0x87, 0x84];
    block.extend(literal_field(b":authority", x.authority.as_bytes()));
    block.extend(literal_field(b"x-after", b"1"));
    let mut all = headers_frame(1, &block, true);
    all.extend(ping(0x74));
    all.extend(settings_frame(&[]));
    p.push(
        x.send("HEADERS, PING, SETTINGS", all)
            .wait(pong_of(0x74), 3_000)
            .quiet(300)
            .done(
                "empty-method-then-ping",
                "a PING and SETTINGS behind a request with an empty :method",
            ),
    );
    // `:method`, `:scheme`, `:authority`, `:path`, each written out, then a new literal name.
    // The first fault is at the field named; the empty value comes after it.
    let written = |index: u8, value: &[u8]| {
        let mut out = vec![index, value.len() as u8];
        out.extend_from_slice(value);
        out
    };
    // Static table names (RFC 7541 Appendix A).
    let (method, path, authority_name) = (2u8, 4u8, 1u8);
    let https = vec![0x87];
    let slash = vec![0x84];
    for (id, what, fields) in [
        (
            "fault-method-then-empty-authority",
            "a method in lowercase, then an empty :authority",
            [
                written(method, b"get"),
                https.clone(),
                written(authority_name, b""),
                slash.clone(),
            ],
        ),
        (
            "fault-path-then-empty-authority",
            "a relative :path, then an empty :authority",
            [
                written(method, b"GET"),
                written(path, b"robots.txt"),
                written(authority_name, b""),
                https.clone(),
            ],
        ),
        (
            "fault-scheme-then-empty-authority",
            "a :scheme that is none, then an empty :authority",
            [
                vec![0x82],
                written(6, b"ht!p"),
                written(authority_name, b""),
                slash.clone(),
            ],
        ),
        (
            "fault-authority-then-empty-path",
            "an :authority with a space, then an empty :path",
            [
                vec![0x82],
                written(authority_name, b"a b"),
                https.clone(),
                written(path, b""),
            ],
        ),
    ] {
        let x = b().open();
        let mut block = fields.concat();
        block.extend(literal_field(b"x-after", b"1"));
        p.push(
            x.probe_then_ping("HEADERS", headers_frame(1, &block, true))
                .done(id, what),
        );
    }
}

/// A PING of three bytes: a connection error that every server must raise.
fn bad_ping() -> Vec<u8> {
    raw_frame(6, 0, 0, b"abc")
}

/// What is already queued, and what is under way, when a connection error comes.
fn connection_error_probes(p: &mut Vec<Probe>, b: &dyn Fn() -> B) {
    let mut first = PREFACE.to_vec();
    first.extend(settings_frame(&[]));
    first.extend(bad_ping());
    p.push(
        b().send("preface, SETTINGS, bad PING", first)
            .closed()
            .done(
                "error-after-settings",
                "a connection error right behind the client's SETTINGS",
            ),
    );
    p.push(
        b().open()
            .send("PING, bad PING", [ping(0x72), bad_ping()].concat())
            .closed()
            .done("error-after-ping", "a connection error right behind a PING"),
    );
    let x = b().open();
    let both = [x.get(1, "/"), bad_ping()].concat();
    p.push(x.send("GET, bad PING", both).closed().done(
        "error-after-request",
        "a connection error right behind a request",
    ));
    let x = b().open();
    let both = [x.request(1, "GET", "/", &[("X-Test", "1")]), bad_ping()].concat();
    p.push(x.send("bad GET, bad PING", both).closed().done(
        "error-after-bad-request",
        "a connection error right behind a refused request",
    ));

    // A response held back by a window of zero.
    let held = || b().open_with(&[(SettingId::INITIAL_WINDOW_SIZE, 0)], None);
    let x = held();
    let get = x.get(1, "/");
    p.push(
        x.send("GET /", get)
            .quiet(600)
            .send("bad PING", bad_ping())
            .closed()
            .done(
                "error-while-blocked",
                "a connection error while a response waits for window",
            ),
    );
    let x = held();
    let get = x.get(1, "/");
    p.push(
        x.send("GET /", get)
            .quiet(600)
            .send("RST_STREAM", raw_frame(3, 0, 1, &8u32.to_be_bytes()))
            .quiet(600)
            .send("bad PING", bad_ping())
            .closed()
            .done(
                "reset-blocked-then-error",
                "a connection error after a blocked response was cancelled",
            ),
    );
    let x = held();
    let get = x.get(1, "/");
    let again = x.get(1, "/");
    p.push(
        x.send("GET /", get)
            .quiet(600)
            .probe_then_ping("HEADERS again on stream 1", again)
            .done(
                "headers-half-closed",
                "HEADERS on a stream whose request ended and whose response waits",
            ),
    );
    let x = held();
    let get = x.get(1, "/");
    p.push(
        x.send("GET /", get)
            .quiet(600)
            .probe_then_ping("DATA on stream 1", data(1, b"x", false))
            .done(
                "data-half-closed-blocked",
                "DATA on a stream whose request ended and whose response waits",
            ),
    );

    // A field with an empty value that is refused, then a literal field with a new name.
    let fields: [FieldsThenLiteral; 5] = [
        (
            "uppercase-empty-then-literal",
            "an uppercase name with an empty value, then a new literal name",
            &[("Ab", "")],
        ),
        (
            "name-space-empty-then-literal",
            "a name with a space and an empty value, then a new literal name",
            &[("a b", "")],
        ),
        (
            "pseudo-unknown-empty-then-literal",
            "an unknown empty pseudo-header, then a new literal name",
            &[(":foo", "")],
        ),
        (
            "content-length-empty-then-literal",
            "an empty content-length, then a new literal name",
            &[("content-length", "")],
        ),
        (
            "error-before-empty-then-literal",
            "a bad field, then an empty one, then a new literal name",
            &[("a b", "1"), ("Ab", "")],
        ),
    ];
    for (id, what, extra) in fields {
        let x = b().open();
        let mut block = x.request_block("GET", "/", extra);
        block.extend(literal_field(b"x-after", b"1"));
        p.push(
            x.send(what, headers_frame(1, &block, true))
                .wait(Until::Ended { streams: vec![1] }, 3_000)
                .send("PING", ping(0x70))
                .wait(pong_of(0x70), 5_000)
                .done(id, what),
        );
    }
    // The encoder would take `host: ` whole from the static table, so it is written out.
    for (id, what, host) in [
        (
            "host-empty-then-literal",
            "an empty host written out, then a new literal name",
            literal_field(b"host", b""),
        ),
        (
            "host-indexed-then-literal",
            "an empty host taken from the table, then a new literal name",
            vec![0x80 | 38],
        ),
    ] {
        let x = b().open();
        let mut block = x.request_block("GET", "/", &[]);
        block.extend(host);
        block.extend(literal_field(b"x-after", b"1"));
        p.push(
            x.send(what, headers_frame(1, &block, true))
                .wait(Until::Ended { streams: vec![1] }, 3_000)
                .send("PING", ping(0x70))
                .wait(pong_of(0x70), 5_000)
                .done(id, what),
        );
    }
    let x = held();
    let mut block = x.request_block("GET", "/", &[("Ab", "")]);
    block.extend(literal_field(b"x-after", b"1"));
    p.push(
        x.probe_then_ping("GET with such fields", headers_frame(1, &block, true))
            .done(
                "empty-then-literal-blocked",
                "such a request with no window for the response body",
            ),
    );
}

/// A probe: its id, what it is, and the fields before the literal one.
type FieldsThenLiteral = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);

/// A literal field with a new name, not added to the dynamic table (name and value under
/// 127 bytes).
fn literal_field(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = vec![0, name.len() as u8];
    out.extend_from_slice(name);
    out.push(value.len() as u8);
    out.extend_from_slice(value);
    out
}

/// The authorities of the CONNECT probes with a port, and the host and port a server
/// that names them back writes: probe, `:authority`, host, port.
pub const CONNECT_AUTHORITIES: [(&str, &str); 2] = [
    ("connect-port", "Tunnel.Example.COM.:8443"),
    ("connect-port-ipv6", "[2001:DB8::1]:8443"),
];

/// Probe, the host its authority names and the port.
pub const CONNECT_AUTHORITY_HOSTS: [(&str, &str, &str); 2] = [
    ("connect-port", "tunnel.example.com", "8443"),
    ("connect-port-ipv6", "2001:db8::1", "8443"),
];

/// CONNECT in its forms.
fn connect_probes(p: &mut Vec<Probe>, b: &dyn Fn() -> B, authority: &str) {
    let connect = |id: &'static str, what: &'static str, fields: &[(&str, &str)]| {
        let x = b().open();
        let f = x.raw_headers(1, fields, true);
        x.send(what, f)
            .wait(Until::Ended { streams: vec![1] }, 3_000)
            .send("PING", ping(0x70))
            .wait(pong_of(0x70), 5_000)
            .done(id, what)
    };
    let method = (":method", "CONNECT");
    let scheme = (":scheme", "https");
    let path = (":path", "/");
    let name = (":authority", authority);
    let [(plain, host_port), (six, six_port)] = CONNECT_AUTHORITIES;
    let port = (":authority", host_port);
    p.push(connect(
        plain,
        "CONNECT to a host and port",
        &[method, port],
    ));
    p.push(connect(
        six,
        "CONNECT to an IPv6 address and port",
        &[method, (":authority", six_port)],
    ));
    p.push(connect(
        "connect-userinfo",
        "CONNECT with userinfo in :authority",
        &[method, (":authority", "u@tunnel.example:8443")],
    ));
    p.push(connect(
        "connect-scheme-path",
        "CONNECT with :scheme and :path",
        &[method, scheme, name, path],
    ));
    p.push(connect(
        "connect-scheme",
        "CONNECT with :scheme",
        &[method, scheme, port],
    ));
    p.push(connect(
        "connect-path",
        "CONNECT with :path",
        &[method, port, path],
    ));
    for (id, what, value) in CONNECT_PATHS {
        p.push(connect(id, what, &[method, scheme, name, (":path", value)]));
    }
}

/// CONNECT with :scheme and a :path that is not a path, or an unusual one: probe, what it
/// is, `:path`.
pub const CONNECT_PATHS: [(&str, &str, &str); 9] = [
    ("connect-path-percent", "CONNECT with a :path of `/%`", "/%"),
    (
        "connect-path-percent-letters",
        "CONNECT with a :path of `/%zz`",
        "/%zz",
    ),
    (
        "connect-path-percent-valid",
        "CONNECT with a :path of `/%41`",
        "/%41",
    ),
    (
        "connect-path-percent-zero",
        "CONNECT with a :path of `/%00`",
        "/%00",
    ),
    (
        "connect-path-space",
        "CONNECT with a space in :path",
        "/a b",
    ),
    (
        "connect-path-above-root",
        "CONNECT with a :path of `/..`",
        "/..",
    ),
    (
        "connect-path-below-root",
        "CONNECT with a :path of `/a/..`",
        "/a/..",
    ),
    (
        "connect-path-escaped-dots",
        "CONNECT with a :path of `/%2e%2e`",
        "/%2e%2e",
    ),
    (
        "connect-path-query-percent",
        "CONNECT with a `%` that is no escape in the query",
        "/?%",
    ),
];

/// Fields a request may hold once, and values some servers refuse.
fn request_value_probes(p: &mut Vec<Probe>, b: &dyn Fn() -> B, authority: &str) {
    // Each name once, then twice. `expect` has a probe of its own: a server may answer
    // the second one in a way of its own.
    let fields = single_fields(authority);
    let (expect, others): (Vec<_>, Vec<_>) = fields.into_iter().partition(|(n, _)| *n == "expect");
    for (id, what, list) in [
        (
            "single-value-fields",
            "a field once and a field twice",
            others,
        ),
        ("single-value-expect", "expect once and twice", expect),
    ] {
        let mut x = b().open();
        let mut stream = 1u32;
        for batch in list.chunks(8) {
            let mut out = Vec::new();
            let mut streams = Vec::new();
            for (name, value) in batch {
                for twice in [false, true] {
                    let mut extra = vec![(*name, value.as_str())];
                    if twice {
                        extra.push((*name, value.as_str()));
                    }
                    out.extend(x.request(stream, "GET", "/robots.txt", &extra));
                    streams.push(stream);
                    stream += 2;
                }
            }
            x = x
                .send("GETs with one field once, then twice", out)
                .ended(&streams);
        }
        p.push(
            x.send("PING", ping(0x70))
                .wait(pong_of(0x70), 5_000)
                .done(id, what),
        );
    }

    let base = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", authority),
        (":path", "/"),
    ];
    let single = |id: &'static str, what: &'static str, fields: &[(&str, &str)]| {
        let x = b().open();
        let f = x.raw_headers(1, fields, true);
        x.send(what, f)
            .wait(Until::Ended { streams: vec![1] }, 3_000)
            .send("PING", ping(0x70))
            .wait(pong_of(0x70), 5_000)
            .done(id, what)
    };
    p.push(single(
        "scheme-uppercase",
        ":scheme HTTPS",
        &[base[0], (":scheme", "HTTPS"), base[2], base[3]],
    ));
    p.push(single(
        "scheme-malformed",
        ":scheme a:b",
        &[base[0], (":scheme", "a:b"), base[2], base[3]],
    ));
    let userinfo = format!("user@{authority}");
    p.push(single(
        "authority-userinfo",
        "userinfo in :authority",
        &[base[0], base[1], (":authority", &userinfo), base[3]],
    ));
    p.push(single(
        "host-empty",
        "an empty host beside :authority",
        &[base[0], base[1], base[2], base[3], ("host", "")],
    ));
    p.push(single(
        "host-empty-only",
        "an empty host and no :authority",
        &[base[0], base[1], base[3], ("host", "")],
    ));

    // A value x-t: a?b for some control bytes, a tab and a byte above 0x7f.
    let mut x = b().open();
    let mut out = Vec::new();
    let mut streams = Vec::new();
    for (i, byte) in CONTROL_BYTES.iter().enumerate() {
        let stream = 1 + 2 * i as u32;
        let value = [b'a', *byte, b'b'];
        let block = encode_block(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", authority.as_bytes()),
            (b":path", b"/robots.txt"),
            (b"x-t", &value),
        ]);
        out.extend(headers_frame(stream, &block, true));
        streams.push(stream);
    }
    x = x
        .send("GETs with a control byte in a value", out)
        .ended(&streams);
    p.push(
        x.send("PING", ping(0x70))
            .wait(pong_of(0x70), 5_000)
            .done("value-control-bytes", "a value a?b for some bytes"),
    );
}

/// The bytes of `value-control-bytes`, in stream order.
pub const CONTROL_BYTES: [u8; 5] = [0x01, 0x09, 0x1f, 0x7f, 0x80];

/// The fields of `single-value-fields`, in stream order, with a value each is served with.
pub fn single_fields(authority: &str) -> Vec<(&'static str, String)> {
    let date = "Sat, 14 Mar 2026 09:26:53 GMT";
    let credentials = "Basic dXNlcjpwYXNz";
    [
        ("host", authority),
        ("content-length", "0"),
        ("content-type", "text/plain"),
        ("content-range", "bytes 0-1/2"),
        ("authorization", credentials),
        ("proxy-authorization", credentials),
        ("cookie", "a=1"),
        ("user-agent", "probe/1"),
        ("referer", "https://x.example/"),
        ("accept", "*/*"),
        ("range", "bytes=0-1"),
        ("if-modified-since", date),
        ("if-unmodified-since", date),
        ("if-match", "*"),
        ("if-none-match", "\"x\""),
        ("if-range", "\"x\""),
        ("expect", "100-continue"),
        ("x-forwarded-for", "192.0.2.1"),
        ("date", date),
        ("via", "1.1 x"),
        ("max-forwards", "5"),
        ("transfer-encoding", "chunked"),
    ]
    .into_iter()
    .map(|(n, v)| (n, v.to_string()))
    .collect()
}

/// A client that is slow to send, or sends only PINGs while a response waits.
fn slow_input_probes(p: &mut Vec<Probe>, b: &dyn Fn() -> B) {
    let x = b().open();
    let get = x.get(1, "/");
    // The frame header and three bytes of the block, then a byte every 8 s.
    let mut x = x.send("HEADERS frame header and 3 bytes", get[..12].to_vec());
    for byte in get.iter().skip(12).take(7) {
        x = x
            .wait(Until::Closed, 8_000)
            .send("one more byte", vec![*byte]);
    }
    p.push(x.wait(Until::Closed, 150_000).slow(
        "timeout-trickled-headers",
        "a HEADERS frame that arrives a byte at a time",
    ));
    let x = b().open();
    let get = x.get(1, "/");
    p.push(
        x.send("HEADERS frame header and 3 bytes", get[..12].to_vec())
            .wait(Until::Closed, 150_000)
            .slow(
                "timeout-partial-headers-frame",
                "a HEADERS frame never finished",
            ),
    );
    let x = b().open_with(&[(SettingId::INITIAL_WINDOW_SIZE, 0)], None);
    let get = x.get(1, "/");
    p.push(x.send("GET /", get).pinged(10_000, 100_000).slow(
        "timeout-send-stall-pinged",
        "a blocked response and a PING every 10 s",
    ));
    let x = b().open();
    let bad = x.request(1, "GET", "/", &[("X-Test", "1")]);
    p.push(
        x.send("GET with an uppercase name", bad)
            .wait(Until::Closed, 100_000)
            .slow("timeout-idle-after-refused", "idle after a refused request"),
    );
}

/// Cancelled requests and floods, paced and in bursts: what limits the server has on them.
fn abuse_probes(p: &mut Vec<Probe>, b: &dyn Fn() -> B) {
    p.push(
        b().open()
            .cancel_each("/robots.txt", 1100, 1)
            .after_flood()
            .compact(
                "cancel-paced",
                "1100 requests one at a time, each cancelled after its response HEADERS",
            ),
    );
    p.push(
        b().open_with(&[(SettingId::INITIAL_WINDOW_SIZE, 0)], None)
            .cancel_each(LARGE, 300, 2)
            .after_flood()
            .compact(
                "cancel-paced-open",
                "the same with a zero window, so that each response is still under way",
            ),
    );
    let reset = |x: B, first_stream: u32, count: u32| {
        x.flood(
            "streams opened and reset",
            FloodKind::RapidReset { first_stream },
            count,
            count,
        )
    };
    for (id, what, count) in [
        (
            "burst-reset-240",
            "240 streams opened and reset in one write",
            240,
        ),
        (
            "burst-reset-300",
            "300 streams opened and reset in one write",
            300,
        ),
    ] {
        p.push(reset(b().open(), 1, count).after_flood().compact(id, what));
    }
    let twice = reset(reset(b().open(), 1, 200).quiet(700), 401, 200);
    p.push(twice.after_flood().compact(
        "burst-reset-200-twice",
        "200 streams opened and reset, a pause, 200 more",
    ));
    let thrice = reset(
        reset(reset(b().open(), 1, 300).quiet(700), 601, 300).quiet(700),
        1201,
        300,
    );
    p.push(thrice.after_flood().compact(
        "burst-reset-300-thrice",
        "three bursts of 300 streams opened and reset, pauses between",
    ));
    p.push(
        b().open()
            .flood(
                "requests",
                FloodKind::Requests {
                    first_stream: 1,
                    path: "/robots.txt".into(),
                },
                300,
                300,
            )
            .after_flood()
            .compact("burst-requests-300", "300 complete requests in one write"),
    );
    {
        let x = b().open_with(&[(SettingId::INITIAL_WINDOW_SIZE, 10)], None);
        let open = headers_frame(1, &x.request_block("GET", "/robots.txt", &[]), false);
        let mut late = data(1, b"", true);
        late.extend(data(1, b"zzzzzzzzzz", true));
        p.push(
            x.send("GET without END_STREAM", open)
                .quiet(600)
                .send("DATA END_STREAM, DATA END_STREAM", late)
                .quiet(600)
                .send("PING", ping(0x53))
                .wait(pong_of(0x53), T)
                .done(
                    "data-after-body",
                    "DATA behind the END_STREAM of a body while the response waits for window",
                ),
        );
    }
    let big_window = [(SettingId::INITIAL_WINDOW_SIZE, 1 << 30)];
    {
        let x = b().open_with(&big_window, Some(1 << 30));
        let gets: Vec<u8> = (0..200).flat_map(|i| x.get(1 + 2 * i, MEDIUM)).collect();
        p.push(
            x.send("200 GETs", gets)
                .quiet(600)
                .compact("burst-large-200", "200 GETs of 40000 bytes in one write"),
        );
    }
    {
        let x = b().open_with(&big_window, Some(1 << 30));
        let get = x.get(1, HUGE);
        p.push(
            x.send(&format!("GET {HUGE}"), get)
                .stall(700)
                .send("PING", ping(0x51))
                .ended(&[1])
                .wait(pong_of(0x51), T)
                .compact(
                    "download-ping",
                    "PING while a large download is not being read",
                ),
        );
    }
    {
        let x = b().open_with(&big_window, Some(1 << 30));
        let get = x.get(1, HUGE);
        let mut cancel = raw_frame(3, 0, 1, &8u32.to_be_bytes());
        cancel.extend(ping(0x52));
        p.push(
            x.send(&format!("GET {HUGE}"), get)
                .stall(700)
                .send("RST_STREAM(CANCEL)+PING", cancel)
                .wait(pong_of(0x52), T)
                .quiet(600)
                .compact(
                    "download-cancel",
                    "RST_STREAM while a large download is not being read",
                ),
        );
    }
    for (id, what, kind) in [
        ("flood-ping-60000", "60000 PINGs", FloodKind::Ping),
        (
            "flood-settings-60000",
            "60000 empty SETTINGS",
            FloodKind::Settings,
        ),
        (
            "flood-window-update-60000",
            "60000 WINDOW_UPDATEs",
            FloodKind::WindowUpdate,
        ),
    ] {
        p.push(
            b().open()
                .flood(what, kind, 60_000, 100)
                .after_flood()
                .compact(id, what),
        );
    }
}

/// Field names byte by byte, trailers, and other requests the first set does not make.
fn request_probes(p: &mut Vec<Probe>, b: &dyn Fn() -> B, authority: &str) {
    // `x?y` for every byte, each in a HEAD of its own.
    let mut x = b().open();
    let bytes: Vec<u8> = (0..=0xff).collect();
    let mut stream = 1u32;
    for batch in bytes.chunks(32) {
        let mut out = Vec::new();
        let mut streams = Vec::new();
        for &byte in batch {
            let name = [b'x', byte, b'y'];
            let block = encode_block(&[
                (b":method", b"HEAD"),
                (b":scheme", b"https"),
                (b":authority", authority.as_bytes()),
                (b":path", b"/robots.txt"),
                (&name, b"1"),
            ]);
            out.extend(headers_frame(stream, &block, true));
            streams.push(stream);
            stream += 2;
        }
        x = x
            .send("HEADs with one odd field name each", out)
            .ended(&streams);
    }
    p.push(
        x.send("PING", ping(0x70))
            .wait(pong_of(0x70), 5_000)
            .done("field-name-bytes", "a field name x?y for every byte"),
    );

    let a = authority;
    let base = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", a),
        (":path", "/"),
    ];
    let swap = |name: &str, value: &'static str| {
        base.iter()
            .copied()
            .map(|(n, v)| if n == name { (n, value) } else { (n, v) })
            .collect::<Vec<_>>()
    };
    for (id, what, fields) in [
        ("scheme-empty", "an empty :scheme", swap(":scheme", "")),
        (
            "authority-empty",
            "an empty :authority",
            swap(":authority", ""),
        ),
        (
            "method-empty-last",
            "an empty :method as the last field",
            vec![base[1], base[2], base[3], (":method", "")],
        ),
        (
            "path-empty-last",
            "an empty :path as the last field",
            vec![base[0], base[1], base[2], (":path", "")],
        ),
    ] {
        let x = b().open();
        let f = x.raw_headers(1, &fields, true);
        p.push(
            x.send(what, f)
                .wait(Until::Ended { streams: vec![1] }, 3_000)
                .send("PING", ping(0x70))
                .wait(pong_of(0x70), 5_000)
                .done(id, what),
        );
    }
    // An empty :method, then a field with a new name, added to the table or not.
    for (id, what, representation) in [
        (
            "method-empty-then-literal-name",
            "an empty :method, then a new name not added to the table",
            0x00u8,
        ),
        (
            "method-empty-then-indexed-name",
            "an empty :method, then a new name added to the table",
            0x40,
        ),
    ] {
        let x = b().open();
        let mut block = encode_block(&pairs(&swap(":method", "")));
        block.extend([representation, 7]);
        block.extend_from_slice(b"x-after");
        block.extend([1, b'1']);
        p.push(
            x.send(what, headers_frame(1, &block, true))
                .wait(Until::Ended { streams: vec![1] }, 3_000)
                .send("PING", ping(0x70))
                .wait(pong_of(0x70), 5_000)
                .done(id, what),
        );
    }
    {
        let x = b().open();
        let block = x.request_block("GET", "/", &[]);
        let frames = [raw_frame(1, 1, 1, &[]), raw_frame(9, 4, 1, &block)].concat();
        p.push(
            x.send("empty HEADERS, then CONTINUATION", frames)
                .wait(Until::Ended { streams: vec![1] }, 3_000)
                .send("PING", ping(0x70))
                .wait(pong_of(0x70), 5_000)
                .done(
                    "headers-empty-continued",
                    "a HEADERS frame with no fragment, the block in a CONTINUATION",
                ),
        );
    }
    {
        let x = b();
        let mut first = PREFACE.to_vec();
        first.extend(settings_ack());
        first.extend(settings_frame(&[]));
        first.extend(x.get(1, "/"));
        p.push(
            x.send("preface, SETTINGS ACK, SETTINGS, GET", first)
                .wait(Until::Ended { streams: vec![1] }, 3_000)
                .send("PING", ping(0x70))
                .wait(pong_of(0x70), 5_000)
                .done(
                    "first-frame-settings-ack",
                    "a SETTINGS ACK before the client's SETTINGS",
                ),
        );
    }
    {
        let x = b();
        let mut first = PREFACE.to_vec();
        first.extend(settings_frame(&[]));
        first.extend(x.get(1, "/"));
        p.push(
            x.send("preface, SETTINGS, GET", first)
                .wait(Until::Ended { streams: vec![1] }, 3_000)
                .send("PING", ping(0x70))
                .wait(pong_of(0x70), 5_000)
                .done("get-pipelined", "a GET sent along with the preface"),
        );
    }
    for (id, what, setting) in [
        (
            "settings-connect-protocol-2",
            "SETTINGS_ENABLE_CONNECT_PROTOCOL 2",
            8u16,
        ),
        (
            "settings-no-rfc7540-2",
            "SETTINGS_NO_RFC7540_PRIORITIES 2",
            9,
        ),
    ] {
        p.push(
            b().open()
                .probe_then_ping(what, settings_frame(&[(SettingId(setting), 2)]))
                .done(id, what),
        );
    }
    {
        let x = b().open();
        let block = x.request_block("POST", "/", &[]);
        let frames = [
            headers_frame(1, &block, false),
            data(1, b"abc", false),
            headers_frame(1, &encode_block(&[(b"x-trailer", b"1")]), true),
        ]
        .concat();
        p.push(
            x.send("POST, DATA and trailers", frames)
                .wait(Until::Ended { streams: vec![1] }, 3_000)
                .send("PING", ping(0x70))
                .wait(pong_of(0x70), 5_000)
                .done(
                    "trailers-at-once",
                    "a request with trailers, all in one write",
                ),
        );
    }
    {
        // Needs a location under `/app/` that hands the request to an application (a
        // reverse proxy), which reads the body.
        let x = b().open();
        let block = x.request_block("POST", "/app/submit", &[("content-length", "40000")]);
        let mut y = x.send("POST", headers_frame(1, &block, false)).quiet(700);
        y = y
            .send("DATA 16384", data(1, &[b'a'; 16_384], false))
            .send("DATA 16384", data(1, &[b'a'; 16_384], false))
            .send("DATA 7232", data(1, &[b'a'; 7232], true));
        p.push(y.ended(&[1]).quiet(500).done(
            "post-proxied",
            "a 40000-byte body for a location served by an application",
        ));
    }
    {
        let x = b().open();
        let block = x.request_block("POST", "/app/submit", &[]);
        p.push(
            x.send("POST", headers_frame(1, &block, false))
                .quiet(700)
                .send("DATA 3", data(1, b"abc", false))
                .quiet(300)
                .send(
                    "trailers",
                    headers_frame(1, &encode_block(&[(b"x-trailer", b"1")]), true),
                )
                .wait(Until::Ended { streams: vec![1] }, 3_000)
                .send("PING", ping(0x70))
                .wait(pong_of(0x70), 5_000)
                .done(
                    "post-proxied-trailers",
                    "trailers for a request an application is reading",
                ),
        );
    }
}

/// PINGs while idle, and a client GOAWAY while a response is under way.
fn idle_and_close_probes(p: &mut Vec<Probe>, b: &dyn Fn() -> B) {
    p.push(
        b().open()
            .pinged(2000, 100_000)
            .slow("timeout-idle-new-pinged", "no request, a PING every 2 s"),
    );
    p.push(
        b().open()
            .do_get(1, "/robots.txt")
            .pinged(2000, 100_000)
            .slow(
                "timeout-idle-after-response-pinged",
                "idle after a response, a PING every 2 s",
            ),
    );
    {
        let x = b().open_with(&[(SettingId::INITIAL_WINDOW_SIZE, 30_000)], None);
        let get = x.get(1, LARGE);
        p.push(
            x.send("GET large", get)
                .quiet(600)
                .send("GOAWAY", goaway(0, ErrorCode::NO_ERROR))
                .quiet(600)
                .send(
                    "WINDOW_UPDATE both",
                    [window_update(1, 200_000), window_update(0, 200_000)].concat(),
                )
                .closed()
                .done(
                    "goaway-mid-download",
                    "client GOAWAY while a response waits for window",
                ),
        );
    }
}
