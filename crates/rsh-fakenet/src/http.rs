//! Catch-all HTTP sink: records every request and answers from the persona's rules, or with
//! content retrieved by the fetch proxy when policy allows. HTTP/1.x byte for byte; HTTP/2
//! (prior knowledge, or `h2` chosen in TLS) through the `h2` crate. DNS-over-HTTPS
//! (RFC 8484) requests on the configured paths are answered by the fake DNS.

use std::time::Duration;

use bytes::Bytes;
use rsh_base::BoxedIo;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt as _;

use crate::config::{ConfigError, HeaderSpec, NamePattern, Payload};
use crate::events::{Answer, FakeNetEvent, HttpRequestRecord, PayloadSummary, Protocol};
use crate::fetch::{FetchOutcome, FetchRequest};
use crate::io::{Head, Line, LineIo, Prefixed};
use crate::server::{ConnState, Shared};
use crate::sinks::ArtifactKind;
use crate::util::{lossy, truncate_str};

/// A canned response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpResponseSpec {
    pub status: u16,
    pub reason: String,
    /// Headers in order. `Content-Length`, `Transfer-Encoding` and `Connection` are computed
    /// and ignored here.
    pub headers: Vec<HeaderSpec>,
    pub body: Payload,
}

impl Default for HttpResponseSpec {
    fn default() -> Self {
        Self {
            status: 200,
            reason: "OK".into(),
            headers: vec![HeaderSpec {
                name: "Content-Type".into(),
                value: "text/html".into(),
            }],
            body: Payload::Text("<html><body></body></html>\n".into()),
        }
    }
}

impl HttpResponseSpec {
    fn check(&self, what: &str) -> Result<(), ConfigError> {
        if !(100..=999).contains(&self.status) {
            return Err(ConfigError::new(format!(
                "{what}: bad status {}",
                self.status
            )));
        }
        if self.reason.bytes().any(|b| b == b'\r' || b == b'\n') {
            return Err(ConfigError::new(format!("{what}: bad reason phrase")));
        }
        for h in &self.headers {
            h.check(what)?;
        }
        self.body.check(what)
    }
}

/// A response rule. All non-empty criteria must match (ASCII case-insensitive).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpRule {
    pub methods: Vec<String>,
    pub hosts: Vec<NamePattern>,
    pub path_prefixes: Vec<String>,
    /// Matched against the path without its query (for example `.exe`).
    pub path_suffixes: Vec<String>,
    pub response: HttpResponseSpec,
    /// Whether a `GET` matching this rule may be passed to the fetch proxy.
    pub fetch: bool,
}

impl Default for HttpRule {
    fn default() -> Self {
        Self {
            methods: Vec::new(),
            hosts: Vec::new(),
            path_prefixes: Vec::new(),
            path_suffixes: Vec::new(),
            response: HttpResponseSpec::default(),
            fetch: true,
        }
    }
}

impl HttpRule {
    fn matches(&self, method: &str, host: &str, path: &str) -> bool {
        let lpath = path.to_ascii_lowercase();
        (self.methods.is_empty() || self.methods.iter().any(|m| m.eq_ignore_ascii_case(method)))
            && (self.hosts.is_empty() || self.hosts.iter().any(|h| h.matches(host)))
            && (self.path_prefixes.is_empty()
                || self
                    .path_prefixes
                    .iter()
                    .any(|p| lpath.starts_with(&p.to_ascii_lowercase())))
            && (self.path_suffixes.is_empty()
                || self
                    .path_suffixes
                    .iter()
                    .any(|s| lpath.ends_with(&s.to_ascii_lowercase())))
    }
}

/// HTTP persona.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpPersona {
    /// `Server` header (omitted when `None`).
    pub server_header: Option<String>,
    /// Send a `Date` header.
    pub send_date: bool,
    /// Headers added to every response, after `Server` and `Date`.
    pub common_headers: Vec<HeaderSpec>,
    /// First matching rule wins.
    pub rules: Vec<HttpRule>,
    /// Response when no rule matches.
    pub default_response: HttpResponseSpec,
    /// Whether the default response may be replaced by fetched content.
    pub default_fetch: bool,
    /// Response to unparsable requests (the connection is then closed).
    pub bad_request: HttpResponseSpec,
    /// Response to bodies over `max_body_bytes` (the connection is then closed).
    pub payload_too_large: HttpResponseSpec,
    /// Raw bytes sent to accept a `CONNECT` before tunnelling; `None` answers `CONNECT`
    /// like any other request.
    pub connect_established: Option<String>,
    pub max_header_bytes: usize,
    pub max_headers: usize,
    pub max_body_bytes: usize,
    pub max_requests_per_connection: u32,
    /// HTTP/2 settings.
    pub h2: H2Settings,
    /// DNS over HTTPS.
    pub doh: DohSettings,
}

/// HTTP/2 settings (SETTINGS frame values are visible to the client).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct H2Settings {
    /// Answer HTTP/2 (connection preface). Off: the preface is recorded as a malformed
    /// HTTP/1 request.
    pub enabled: bool,
    pub max_concurrent_streams: u32,
    pub initial_window_size: u32,
    pub max_frame_size: u32,
    /// Bound on the decoded header list of one request.
    pub max_header_list_size: u32,
    /// Raw bytes of the `101` response that accepts an `Upgrade: h2c` request on a cleartext
    /// connection; the connection then speaks HTTP/2 and the upgrading request is answered
    /// as its stream 1. `None` (the default) answers such a request as HTTP/1.1. Upgrading
    /// needs `enabled`, an HTTP/1.1 request without a body, `Connection` naming `Upgrade`
    /// and `HTTP2-Settings`, and one well-formed `HTTP2-Settings` header.
    pub upgrade_response: Option<String>,
    /// Pseudo-header order and other client details are not exposed by the decoder; the
    /// raw stream recorded by the caller keeps them.
    pub handshake_timeout_ms: u64,
}

impl Default for H2Settings {
    fn default() -> Self {
        Self {
            enabled: true,
            max_concurrent_streams: 100,
            initial_window_size: 65_535,
            max_frame_size: 16_384,
            max_header_list_size: 16 * 1024,
            upgrade_response: None,
            handshake_timeout_ms: 10_000,
        }
    }
}

/// DNS over HTTPS (RFC 8484): `GET <path>?dns=<base64url>` and `POST <path>` with an
/// `application/dns-message` body, answered by the fake DNS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DohSettings {
    /// Paths answered as DoH (exact match, without the query). Empty: no DoH.
    pub paths: Vec<String>,
    /// Response headers, in order (the body is the DNS message).
    pub headers: Vec<HeaderSpec>,
    /// Largest DNS message accepted.
    pub max_message_bytes: usize,
}

impl Default for DohSettings {
    fn default() -> Self {
        Self {
            paths: vec!["/dns-query".into()],
            headers: vec![HeaderSpec {
                name: "Content-Type".into(),
                value: "application/dns-message".into(),
            }],
            max_message_bytes: 4096,
        }
    }
}

impl Default for HttpPersona {
    fn default() -> Self {
        Self {
            server_header: None,
            send_date: true,
            common_headers: Vec::new(),
            rules: Vec::new(),
            default_response: HttpResponseSpec::default(),
            default_fetch: true,
            bad_request: HttpResponseSpec {
                status: 400,
                reason: "Bad Request".into(),
                ..HttpResponseSpec::default()
            },
            payload_too_large: HttpResponseSpec {
                status: 413,
                reason: "Payload Too Large".into(),
                ..HttpResponseSpec::default()
            },
            connect_established: Some("HTTP/1.1 200 Connection established\r\n\r\n".into()),
            max_header_bytes: 16 * 1024,
            max_headers: 100,
            max_body_bytes: 8 << 20,
            max_requests_per_connection: 100,
            h2: H2Settings::default(),
            doh: DohSettings::default(),
        }
    }
}

impl HttpPersona {
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if self.max_headers == 0 || self.max_headers > 1_000 {
            return Err(ConfigError::new("http.max_headers must be in 1..=1000"));
        }
        if self.max_header_bytes < 256 {
            return Err(ConfigError::new("http.max_header_bytes must be >= 256"));
        }
        for h in &self.common_headers {
            h.check("http.common_headers")?;
        }
        if let Some(s) = &self.server_header
            && s.bytes().any(|b| b == b'\r' || b == b'\n')
        {
            return Err(ConfigError::new("http.server_header: bad value"));
        }
        self.default_response.check("http.default_response")?;
        self.bad_request.check("http.bad_request")?;
        self.payload_too_large.check("http.payload_too_large")?;
        for (i, r) in self.rules.iter().enumerate() {
            r.response.check(&format!("http.rules[{i}]"))?;
        }
        let h = &self.h2;
        if h.max_concurrent_streams == 0
            || h.max_concurrent_streams > 1_000
            || !(16_384..=16_777_215).contains(&h.max_frame_size)
            || h.initial_window_size == 0
            || h.initial_window_size > 2_147_483_647
            || h.max_header_list_size < 256
            || h.handshake_timeout_ms == 0
        {
            return Err(ConfigError::new(
                "http.h2: max_concurrent_streams 1..=1000, max_frame_size 16384..=16777215, \
                 initial_window_size 1..=2^31-1, max_header_list_size >= 256, handshake_timeout_ms > 0",
            ));
        }
        if let Some(r) = &h.upgrade_response
            && (!r.starts_with("HTTP/1.1 101") || !r.ends_with("\r\n\r\n") || r.len() > 4096)
        {
            return Err(ConfigError::new(
                "http.h2.upgrade_response: a complete HTTP/1.1 101 response head",
            ));
        }
        for p in &self.doh.paths {
            if !p.starts_with('/') || p.len() > 256 || p.bytes().any(|b| b <= b' ' || b == b'?') {
                return Err(ConfigError::new(format!("http.doh.paths: bad path {p:?}")));
            }
        }
        for h in &self.doh.headers {
            h.check("http.doh.headers")?;
        }
        if !(12..=65_535).contains(&self.doh.max_message_bytes) {
            return Err(ConfigError::new(
                "http.doh.max_message_bytes must be 12..=65535",
            ));
        }
        Ok(())
    }

    fn select(&self, method: &str, host: &str, path: &str) -> (&HttpResponseSpec, bool) {
        match self.rules.iter().find(|r| r.matches(method, host, path)) {
            Some(r) => (&r.response, r.fetch),
            None => (&self.default_response, self.default_fetch),
        }
    }
}

/// How an HTTP session ended.
pub(crate) enum HttpExit {
    Done,
    /// The client sent `CONNECT host:port` and the tunnel was accepted.
    Tunnel {
        host: String,
        port: u16,
        io: BoxedIo,
    },
}

/// Status line, headers and body to send.
struct Outgoing {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Bytes,
}

fn http_date(shared: &Shared) -> String {
    let fmt = time::macros::format_description!(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
    );
    time::OffsetDateTime::from(shared.env.now())
        .to_offset(time::UtcOffset::UTC)
        .format(&fmt)
        .unwrap_or_default()
}

fn is_computed_header(name: &str) -> bool {
    ["content-length", "transfer-encoding", "connection"]
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
}

fn render(
    shared: &Shared,
    out: &Outgoing,
    head_only: bool,
    close: bool,
    keep_alive_10: bool,
) -> Vec<u8> {
    let p = &shared.cfg.http;
    let mut text = format!("HTTP/1.1 {} {}\r\n", out.status, out.reason);
    if let Some(s) = &p.server_header {
        text.push_str(&format!("Server: {s}\r\n"));
    }
    if p.send_date {
        text.push_str(&format!("Date: {}\r\n", http_date(shared)));
    }
    for h in &p.common_headers {
        if !is_computed_header(&h.name) {
            text.push_str(&format!("{}: {}\r\n", h.name, h.value));
        }
    }
    for (name, value) in &out.headers {
        if !is_computed_header(name) {
            text.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    let bodyless = head_only || out.status == 204 || out.status == 304 || out.status < 200;
    if out.status != 204 && out.status >= 200 {
        text.push_str(&format!("Content-Length: {}\r\n", out.body.len()));
    }
    if close {
        text.push_str("Connection: close\r\n");
    } else if keep_alive_10 {
        text.push_str("Connection: keep-alive\r\n");
    }
    text.push_str("\r\n");
    let mut bytes = text.into_bytes();
    if !bodyless {
        bytes.extend_from_slice(&out.body);
    }
    bytes
}

fn from_spec(spec: &HttpResponseSpec) -> Outgoing {
    Outgoing {
        status: spec.status,
        reason: spec.reason.clone(),
        headers: spec
            .headers
            .iter()
            .map(|h| (h.name.clone(), h.value.clone()))
            .collect(),
        body: spec.body.bytes(),
    }
}

enum Body {
    None,
    Data(Vec<u8>, u64),
    TooLarge(u64),
    Malformed(String),
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

async fn read_chunked(r: &mut LineIo, max: usize) -> std::io::Result<Body> {
    let mut body = Vec::new();
    let mut total: u64 = 0;
    for _ in 0..100_000u32 {
        let line = match r.read_line(1024).await? {
            Line::Complete(l) => l,
            Line::TooLong(_) => return Ok(Body::Malformed("chunk size line too long".into())),
            Line::Eof(_) => return Ok(Body::Malformed("eof in chunked body".into())),
        };
        let size_text = lossy(&line, 1024);
        let size_hex = size_text.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            return Ok(Body::Malformed(format!("bad chunk size {size_hex:?}")));
        };
        if size == 0 {
            // Trailer section, bounded.
            for _ in 0..64u32 {
                match r.read_line(8 * 1024).await? {
                    Line::Complete(l) if l.is_empty() => return Ok(Body::Data(body, total)),
                    Line::Complete(_) | Line::TooLong(_) => {}
                    Line::Eof(_) => return Ok(Body::Data(body, total)),
                }
            }
            return Ok(Body::Malformed("too many trailers".into()));
        }
        total = total.saturating_add(size as u64);
        if total > max as u64 {
            return Ok(Body::TooLarge(total));
        }
        let data = r.read_up_to(size).await?;
        if data.len() < size {
            return Ok(Body::Malformed("eof in chunk".into()));
        }
        body.extend_from_slice(&data);
        match r.read_line(16).await? {
            Line::Complete(l) if l.is_empty() => {}
            _ => return Ok(Body::Malformed("missing CRLF after chunk".into())),
        }
    }
    Ok(Body::Malformed("too many chunks".into()))
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    let a = authority.trim();
    if let Some(rest) = a.strip_prefix('[') {
        if let Some((h, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (h.to_owned(), port);
        }
        return (a.to_owned(), default_port);
    }
    match a.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h.to_owned(), p.parse().unwrap_or(default_port)),
        _ => (a.to_owned(), default_port),
    }
}

/// Whether `host` can be written into a URL without changing what the URL names (no user
/// information, path, query or fragment delimiters).
fn plausible_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
}

/// Whether the target of a request is in absolute form.
fn is_absolute(target: &str) -> bool {
    target.starts_with("http://") || target.starts_with("https://")
}

/// The URL the fetch proxy may be asked for on behalf of a request, or `None` when the host
/// or target cannot be put into one faithfully (then nothing is fetched).
fn url_to_fetch(tls: bool, host: &str, port: u16, target: &str) -> Option<String> {
    if is_absolute(target) {
        return Some(target.to_owned());
    }
    if !target.starts_with('/') || !plausible_host(host) {
        return None;
    }
    let (scheme, default) = if tls { ("https", 443) } else { ("http", 80) };
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    Some(if port == default {
        format!("{scheme}://{host}{target}")
    } else {
        format!("{scheme}://{host}:{port}{target}")
    })
}

/// The path rules are matched against: that of the URL for an absolute-form target.
fn rule_path(target: &str) -> &str {
    let path = match target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        Some(rest) => rest.find('/').and_then(|i| rest.get(i..)).unwrap_or("/"),
        None => target,
    };
    path.split(['?', '#']).next().unwrap_or("")
}

/// The first "head" of the HTTP/2 connection preface (RFC 9113 §3.4).
const H2_PREFACE_HEAD: &[u8] = b"PRI * HTTP/2.0\r\n\r\n";

/// Headers HTTP/2 forbids (RFC 9113 §8.2.2), never sent on a stream.
fn is_connection_specific(name: &str) -> bool {
    [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
    ]
    .iter()
    .any(|h| name.eq_ignore_ascii_case(h))
}

/// Serves HTTP/2 on `io` (the preface not yet consumed) until the client closes, a limit is
/// reached, or the connection idles. Streams are answered one at a time, in arrival order.
async fn serve_h2(
    shared: &Shared,
    st: &mut ConnState,
    io: BoxedIo,
    mut upgraded: bool,
) -> HttpExit {
    let persona = &shared.cfg.http;
    let h = &persona.h2;
    let idle = Duration::from_millis(shared.cfg.limits.idle_timeout_ms);
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(h.max_concurrent_streams)
        .initial_window_size(h.initial_window_size)
        .max_frame_size(h.max_frame_size)
        .max_header_list_size(h.max_header_list_size)
        .max_send_buffer_size(persona.max_body_bytes.clamp(64 * 1024, 16 << 20));
    let handshake = builder.handshake::<_, Bytes>(io);
    let mut conn = match tokio::time::timeout(
        Duration::from_millis(h.handshake_timeout_ms),
        handshake,
    )
    .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            shared.anomaly(
                st,
                Protocol::Http,
                crate::events::AnomalyKind::Malformed,
                &format!("HTTP/2 handshake failed: {e}"),
            );
            return HttpExit::Done;
        }
        Err(_) => return HttpExit::Done,
    };
    let mut served: u32 = 0;
    loop {
        if served >= persona.max_requests_per_connection {
            break;
        }
        let deadline = st.deadline.min(tokio::time::Instant::now() + idle);
        let (req, respond) = match tokio::time::timeout_at(deadline, conn.accept()).await {
            Ok(Some(Ok(pair))) => pair,
            Ok(Some(Err(e))) => {
                if !e.is_io() && !e.is_go_away() {
                    shared.anomaly(
                        st,
                        Protocol::Http,
                        crate::events::AnomalyKind::Malformed,
                        &format!("HTTP/2 protocol error: {e}"),
                    );
                }
                return HttpExit::Done;
            }
            Ok(None) | Err(_) => return HttpExit::Done,
        };
        served = served.saturating_add(1);
        let handled = {
            let deadline = st.deadline;
            let stream = h2_stream(shared, st, req, respond, std::mem::take(&mut upgraded));
            tokio::pin!(stream);
            let mut open = true;
            let finished = tokio::time::timeout_at(deadline, async {
                tokio::select! {
                    () = &mut stream => return,
                    // Keep the connection moving (body frames, window updates) meanwhile.
                    _ = std::future::poll_fn(|cx| conn.poll_closed(cx)) => {}
                }
                // The client is gone; what it asked is still recorded.
                open = false;
                (&mut stream).await;
            })
            .await
            .is_ok();
            finished && open
        };
        if !handled {
            return HttpExit::Done;
        }
    }
    conn.graceful_shutdown();
    let deadline = st.deadline.min(tokio::time::Instant::now() + idle);
    let _ =
        tokio::time::timeout_at(deadline, std::future::poll_fn(|cx| conn.poll_closed(cx))).await;
    HttpExit::Done
}

/// Reads an HTTP/2 request body up to `max` bytes.
async fn h2_body(body: &mut h2::RecvStream, max: usize, idle: Duration) -> Body {
    let mut data: Vec<u8> = Vec::new();
    let mut total: u64 = 0;
    loop {
        let chunk = match tokio::time::timeout(idle, body.data()).await {
            Err(_) => return Body::Malformed("body timed out".into()),
            Ok(None) => break,
            Ok(Some(Err(e))) => return Body::Malformed(format!("body: {e}")),
            Ok(Some(Ok(c))) => c,
        };
        let _ = body.flow_control().release_capacity(chunk.len());
        total = total.saturating_add(chunk.len() as u64);
        if total > max as u64 {
            return Body::TooLarge(total);
        }
        data.extend_from_slice(&chunk);
    }
    if data.is_empty() {
        Body::None
    } else {
        Body::Data(data, total)
    }
}

/// Answers one HTTP/2 stream.
async fn h2_stream(
    shared: &Shared,
    st: &ConnState,
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    upgraded: bool,
) {
    let persona = &shared.cfg.http;
    let idle = Duration::from_millis(shared.cfg.limits.idle_timeout_ms);
    let in_before = st.counters.inbound();
    let out_before = st.counters.outbound();
    let (parts, mut recv) = req.into_parts();
    let method = parts.method.as_str().to_owned();
    let headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .take(persona.max_headers)
        .map(|(n, v)| (n.as_str().to_owned(), lossy(v.as_bytes(), 8 * 1024)))
        .collect();
    let target = parts
        .uri
        .path_and_query()
        .map(|p| truncate_str(p.as_str(), 8 * 1024))
        .unwrap_or_else(|| "/".to_owned());
    let authority = parts
        .uri
        .authority()
        .map(|a| a.as_str().to_owned())
        .or_else(|| header(&headers, "host").map(str::to_owned));
    let default_port = if st.ctx.tls { 443 } else { 80 };
    let named = authority
        .as_deref()
        .map(|a| split_host_port(a, default_port))
        .filter(|(h, _)| !h.is_empty());
    let port = named.as_ref().map_or(default_port, |(_, p)| *p);
    let host = named
        .map(|(h, _)| h)
        .or_else(|| st.ctx.destination_name.clone())
        .unwrap_or_else(|| st.ctx.destination.ip().to_string());
    let host = truncate_str(&host, 255);
    let fetch_url = url_to_fetch(st.ctx.tls, &host, port, &target);
    let scheme = parts
        .uri
        .scheme_str()
        .map(str::to_owned)
        .unwrap_or_else(|| if st.ctx.tls { "https" } else { "http" }.to_owned());
    let host_part = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let url = format!("{scheme}://{host_part}{target}");
    let body = h2_body(&mut recv, persona.max_body_bytes, idle).await;
    let mut head_raw = format!("{method} {target} HTTP/2\r\n").into_bytes();
    for (n, v) in &headers {
        head_raw.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
    }
    head_raw.extend_from_slice(b"\r\n");
    // The upgrading request was recorded as it arrived, in HTTP/1.1.
    let mut notes = vec![if upgraded {
        "http/2 stream 1 of an h2c upgrade".to_owned()
    } else {
        "http/2 (head reconstructed from decoded headers)".to_owned()
    }];
    let mut body_summary = None;
    match &body {
        Body::Data(data, total) => {
            body_summary = Some(shared.summarize(data, *total));
            shared
                .store(
                    st,
                    Bytes::from(data.clone()),
                    ArtifactKind::HttpRequestBody {
                        method: method.clone(),
                        url: url.clone(),
                    },
                )
                .await;
        }
        Body::TooLarge(n) => notes.push(format!("body of {n} bytes over limit")),
        Body::Malformed(why) => notes.push(why.clone()),
        Body::None => {}
    }
    let mut ctx = st.ctx_now(shared);
    ctx.destination_name = Some(host.clone());
    if !upgraded {
        shared.emit(FakeNetEvent::HttpRequest {
            ctx,
            request: HttpRequestRecord {
                method: method.clone(),
                target: target.clone(),
                version: None,
                host: Some(host.clone()),
                headers: headers.clone(),
                head_raw,
                body: body_summary.clone(),
                malformed: match &body {
                    Body::Malformed(why) => Some(why.clone()),
                    _ => None,
                },
            },
        });
    }
    let (out, answer) = decide(
        shared,
        st,
        &method,
        &host,
        &target,
        fetch_url.as_deref(),
        &headers,
        &body,
        &mut notes,
    )
    .await;
    let status = http::StatusCode::from_u16(out.status)
        .ok()
        .filter(|s| s.as_u16() >= 200)
        .unwrap_or(http::StatusCode::BAD_GATEWAY);
    let mut builder = http::Response::builder().status(status);
    let mut add = |name: &str, value: &str| {
        if is_computed_header(name) || is_connection_specific(name) {
            return;
        }
        if let (Ok(n), Ok(v)) = (
            http::header::HeaderName::from_bytes(name.as_bytes()),
            http::header::HeaderValue::from_str(value),
        ) {
            builder = std::mem::take(&mut builder).header(n, v);
        }
    };
    if let Some(s) = &persona.server_header {
        add("server", s);
    }
    if persona.send_date {
        add("date", &http_date(shared));
    }
    for h in &persona.common_headers {
        add(&h.name, &h.value);
    }
    for (n, v) in &out.headers {
        add(n, v);
    }
    let bodyless = method.eq_ignore_ascii_case("HEAD")
        || status == http::StatusCode::NO_CONTENT
        || status == http::StatusCode::NOT_MODIFIED;
    if status != http::StatusCode::NO_CONTENT {
        builder = builder.header(http::header::CONTENT_LENGTH, out.body.len());
    }
    let sent = match builder.body(()) {
        Ok(resp) => match respond.send_response(resp, bodyless || out.body.is_empty()) {
            Ok(mut send) if !bodyless && !out.body.is_empty() => {
                send.reserve_capacity(out.body.len());
                send.send_data(out.body.clone(), true).is_ok()
            }
            Ok(_) => true,
            Err(_) => false,
        },
        Err(_) => {
            respond.send_reset(h2::Reason::INTERNAL_ERROR);
            false
        }
    };
    if !sent {
        notes.push("response not sent".into());
    }
    let summary = format!("{method} {}", truncate_str(&format!("{host}{target}"), 512));
    let mut v = shared.verdict(st, Protocol::Http, summary, answer);
    v.ctx.destination_name = Some(host);
    v.bytes_in = st.counters.inbound().saturating_sub(in_before);
    v.bytes_out = st.counters.outbound().saturating_sub(out_before);
    v.payload = body_summary;
    v.notes = notes;
    shared.emit(FakeNetEvent::Verdict(v));
}

/// The client connection preface (RFC 9113 §3.4).
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_FRAME_HEAD: usize = 9;
/// Largest frame a peer may send before knowing our settings, and so the largest we build.
const H2_DEFAULT_FRAME: usize = 16_384;

/// An HPACK integer with a 7-bit prefix (RFC 7541 §5.1), without Huffman coding.
fn hpack_string(out: &mut Vec<u8>, text: &[u8]) {
    let mut n = text.len();
    if n < 127 {
        out.push(u8::try_from(n).unwrap_or(0));
    } else {
        out.push(127);
        n -= 127;
        while n >= 128 {
            out.push(u8::try_from(n % 128).unwrap_or(0) | 0x80);
            n /= 128;
        }
        out.push(u8::try_from(n).unwrap_or(0));
    }
    out.extend_from_slice(text);
}

/// Whether `value`, a comma-separated list, names `token`.
fn has_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|t| t.trim().eq_ignore_ascii_case(token))
}

/// The `HEADERS` frame of stream 1 for a request that asks to upgrade to h2c; `None` when it
/// does not ask properly (RFC 7540 §3.2) or would not fit one frame.
fn upgrade_stream(method: &str, target: &str, headers: &[(String, String)]) -> Option<Vec<u8>> {
    let all = |name: &'static str| {
        headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let asks = |name: &'static str, token: &str| all(name).any(|v| has_token(v, token));
    if !asks("upgrade", "h2c")
        || !asks("connection", "upgrade")
        || !asks("connection", "http2-settings")
    {
        return None;
    }
    let mut settings = all("http2-settings");
    let (Some(value), None) = (settings.next(), settings.next()) else {
        return None;
    };
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value.trim().trim_end_matches('='))
        .ok()?;
    if !decoded.len().is_multiple_of(6) {
        return None;
    }
    // Literal fields without indexing (RFC 7541 §6.2.2), which leave the dynamic table alone.
    let mut block = Vec::new();
    let mut field = |name: &str, value: &str| {
        block.push(0);
        hpack_string(&mut block, name.as_bytes());
        hpack_string(&mut block, value.as_bytes());
    };
    let path = match target.split_once("://") {
        Some((_, rest)) => rest.find('/').and_then(|i| rest.get(i..)).unwrap_or("/"),
        None => target,
    };
    field(":method", method);
    field(":scheme", "http");
    field(":path", path);
    if let Some(host) = all("host").next() {
        field(":authority", host);
    }
    for (name, value) in headers {
        let name = name.to_ascii_lowercase();
        if is_connection_specific(&name)
            || name == "host"
            || name == "http2-settings"
            || name == "te"
        {
            continue;
        }
        field(&name, value);
    }
    if block.len() > H2_DEFAULT_FRAME {
        return None;
    }
    let length = u32::try_from(block.len()).ok()?.to_be_bytes();
    let mut frame = Vec::with_capacity(H2_FRAME_HEAD.saturating_add(block.len()));
    frame.extend_from_slice(length.get(1..)?);
    // HEADERS, END_STREAM | END_HEADERS, stream 1.
    frame.extend_from_slice(&[1, 0x05, 0, 0, 0, 1]);
    frame.extend_from_slice(&block);
    Some(frame)
}

/// Reads the client's preface and first `SETTINGS` frame after the `101`, then serves HTTP/2
/// with `stream_1` placed after them, as though the client had sent it.
async fn upgrade_to_h2(
    shared: &Shared,
    st: &mut ConnState,
    mut io: BoxedIo,
    mut seen: Vec<u8>,
    stream_1: Vec<u8>,
) -> HttpExit {
    let persona = &shared.cfg.http;
    let until = st
        .deadline
        .min(tokio::time::Instant::now() + Duration::from_millis(persona.h2.handshake_timeout_ms));
    let settings_head = H2_PREFACE.len() + H2_FRAME_HEAD;
    let mut chunk = [0u8; 1024];
    let end = loop {
        let preface = seen.len().min(H2_PREFACE.len());
        if seen.get(..preface) != H2_PREFACE.get(..preface) {
            break None;
        }
        if let Some(&[l0, l1, l2, kind, flags, s0, s1, s2, s3]) =
            seen.get(H2_PREFACE.len()..settings_head)
        {
            let length = usize::from(l0) << 16 | usize::from(l1) << 8 | usize::from(l2);
            // SETTINGS, not an acknowledgement, on stream 0.
            if kind != 4
                || flags & 1 != 0
                || u32::from_be_bytes([s0, s1, s2, s3]) != 0
                || length > H2_DEFAULT_FRAME
            {
                break None;
            }
            if seen.len() >= settings_head.saturating_add(length) {
                break Some(settings_head.saturating_add(length));
            }
        }
        match tokio::time::timeout_at(until, io.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => seen.extend_from_slice(chunk.get(..n).unwrap_or_default()),
            _ => break None,
        }
    };
    let Some(end) = end else {
        shared.anomaly(
            st,
            Protocol::Http,
            crate::events::AnomalyKind::Malformed,
            "h2c upgrade without an HTTP/2 preface",
        );
        return HttpExit::Done;
    };
    let rest = seen.split_off(end.min(seen.len()));
    seen.extend_from_slice(&stream_1);
    seen.extend_from_slice(&rest);
    serve_h2(shared, st, Box::new(Prefixed::new(seen, io)), true).await
}

/// Serves HTTP on `io` until the client closes, a limit is reached, or a tunnel starts.
pub(crate) async fn serve(shared: &Shared, st: &mut ConnState, io: BoxedIo) -> HttpExit {
    let persona = &shared.cfg.http;
    let idle = Duration::from_millis(shared.cfg.limits.idle_timeout_ms);
    let mut r = LineIo::new(io, idle);
    let mut served: u32 = 0;
    loop {
        if served >= persona.max_requests_per_connection {
            return HttpExit::Done;
        }
        let in_before = st.counters.inbound();
        let out_before = st.counters.outbound();
        let head = match r.read_head(persona.max_header_bytes).await {
            Ok(Head::Complete(h)) if served == 0 && persona.h2.enabled && h == H2_PREFACE_HEAD => {
                let (io, rest) = r.into_parts();
                let mut replay = h;
                replay.extend_from_slice(&rest);
                return serve_h2(shared, st, Box::new(Prefixed::new(replay, io)), false).await;
            }
            Ok(Head::Complete(h)) => h,
            Ok(Head::Eof(rest)) if rest.is_empty() => return HttpExit::Done,
            Ok(Head::Eof(rest)) => {
                malformed(
                    shared,
                    st,
                    &mut r,
                    rest,
                    "connection closed mid-head",
                    false,
                )
                .await;
                return HttpExit::Done;
            }
            Ok(Head::TooLarge(head)) => {
                malformed(shared, st, &mut r, head, "request head too large", true).await;
                return HttpExit::Done;
            }
            Err(_) => return HttpExit::Done,
        };
        served = served.saturating_add(1);

        let mut slots = vec![httparse::EMPTY_HEADER; persona.max_headers];
        let mut req = httparse::Request::new(&mut slots);
        match req.parse(&head) {
            Ok(httparse::Status::Complete(_)) => {}
            Ok(httparse::Status::Partial) => {
                malformed(shared, st, &mut r, head, "incomplete request head", true).await;
                return HttpExit::Done;
            }
            Err(e) => {
                malformed(
                    shared,
                    st,
                    &mut r,
                    head,
                    &format!("unparsable request: {e}"),
                    true,
                )
                .await;
                return HttpExit::Done;
            }
        }
        let method = req.method.unwrap_or("").to_owned();
        let target = req.path.unwrap_or("").to_owned();
        let version = req.version;
        let headers: Vec<(String, String)> = req
            .headers
            .iter()
            .map(|h| (h.name.to_owned(), lossy(h.value, 8 * 1024)))
            .collect();

        let host_header = header(&headers, "host").map(str::to_owned);
        let default_port = if st.ctx.tls { 443 } else { 80 };
        let absolute = is_absolute(&target);
        let named = host_header
            .as_deref()
            .map(|h| split_host_port(h, default_port))
            .filter(|(h, _)| !h.is_empty());
        let port = named.as_ref().map_or(default_port, |(_, p)| *p);
        let host = if absolute {
            url::Url::parse(&target)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
        } else {
            named.map(|(h, _)| h)
        }
        .filter(|h| !h.is_empty())
        .or_else(|| st.ctx.destination_name.clone())
        .unwrap_or_else(|| st.ctx.destination.ip().to_string());
        let host = truncate_str(&host, 255);
        if !host.is_empty() {
            st.ctx.destination_name = Some(host.clone());
        }

        // CONNECT tunnels.
        if method.eq_ignore_ascii_case("CONNECT")
            && let Some(established) = &persona.connect_established
        {
            let (thost, tport) = split_host_port(&target, 443);
            let record = HttpRequestRecord {
                method: method.clone(),
                target: target.clone(),
                version,
                host: Some(thost.clone()),
                headers,
                head_raw: head,
                body: None,
                malformed: None,
            };
            shared.emit(FakeNetEvent::HttpRequest {
                ctx: st.ctx_now(shared),
                request: record,
            });
            if r.write_all(established.as_bytes()).await.is_err() {
                return HttpExit::Done;
            }
            let mut v = shared.verdict(
                st,
                Protocol::Http,
                format!("CONNECT {target}"),
                Answer::Sinkholed,
            );
            v.bytes_in = st.counters.inbound().saturating_sub(in_before);
            v.bytes_out = st.counters.outbound().saturating_sub(out_before);
            v.notes.push("tunnel accepted".into());
            shared.emit(FakeNetEvent::Verdict(v));
            let (io, rest) = r.into_parts();
            let io: BoxedIo = Box::new(Prefixed::new(rest, io));
            return HttpExit::Tunnel {
                host: thost,
                port: tport,
                io,
            };
        }

        // Body.
        let te_chunked = header(&headers, "transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let content_length = header(&headers, "content-length").map(|v| v.trim().parse::<u64>());
        let expects_continue =
            header(&headers, "expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue"));
        let body = if te_chunked {
            if expects_continue && r.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err() {
                return HttpExit::Done;
            }
            match read_chunked(&mut r, persona.max_body_bytes).await {
                Ok(b) => b,
                Err(_) => Body::Malformed("read error in body".into()),
            }
        } else {
            match content_length {
                None => Body::None,
                Some(Err(_)) => Body::Malformed("bad Content-Length".into()),
                Some(Ok(0)) => Body::None,
                Some(Ok(n)) if n > persona.max_body_bytes as u64 => Body::TooLarge(n),
                Some(Ok(n)) => {
                    if expects_continue
                        && r.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err()
                    {
                        return HttpExit::Done;
                    }
                    let want = usize::try_from(n).unwrap_or(usize::MAX);
                    match r.read_up_to(want).await {
                        Ok(data) if data.len() == want => Body::Data(data, n),
                        Ok(_) => Body::Malformed("connection closed mid-body".into()),
                        Err(_) => Body::Malformed("read error in body".into()),
                    }
                }
            }
        };

        let url_for_record = if absolute {
            target.clone()
        } else {
            let authority = if host.contains(':') {
                format!("[{host}]")
            } else {
                host.clone()
            };
            format!(
                "{}://{}{}",
                if st.ctx.tls { "https" } else { "http" },
                authority,
                target
            )
        };
        let mut body_summary: Option<PayloadSummary> = None;
        let mut notes = Vec::new();
        let mut close = false;
        match &body {
            Body::Data(data, total) => {
                let mut s = shared.summarize(data, *total);
                s.truncated = false;
                body_summary = Some(s);
                shared
                    .store(
                        st,
                        Bytes::from(data.clone()),
                        ArtifactKind::HttpRequestBody {
                            method: method.clone(),
                            url: url_for_record.clone(),
                        },
                    )
                    .await;
            }
            Body::TooLarge(n) => {
                notes.push(format!("body of {n} bytes over limit"));
                close = true;
            }
            Body::Malformed(why) => {
                notes.push(why.clone());
                close = true;
            }
            Body::None => {}
        }
        let record = HttpRequestRecord {
            method: method.clone(),
            target: target.clone(),
            version,
            host: Some(host.clone()),
            headers: headers.clone(),
            head_raw: head,
            body: body_summary.clone(),
            malformed: match &body {
                Body::Malformed(why) => Some(why.clone()),
                _ => None,
            },
        };
        shared.emit(FakeNetEvent::HttpRequest {
            ctx: st.ctx_now(shared),
            request: record,
        });

        if let Some(accept) = &persona.h2.upgrade_response
            && persona.h2.enabled
            && !st.ctx.tls
            && version == Some(1)
            && matches!(body, Body::None)
            && !te_chunked
            && let Some(stream_1) = upgrade_stream(&method, &target, &headers)
        {
            if r.write_all(accept.as_bytes()).await.is_err() {
                return HttpExit::Done;
            }
            let mut v = shared.verdict(
                st,
                Protocol::Http,
                format!(
                    "h2c upgrade {}",
                    truncate_str(&format!("{host}{target}"), 512)
                ),
                Answer::Sinkholed,
            );
            v.bytes_in = st.counters.inbound().saturating_sub(in_before);
            v.bytes_out = st.counters.outbound().saturating_sub(out_before);
            v.notes.push("upgrade accepted".into());
            shared.emit(FakeNetEvent::Verdict(v));
            let (io, rest) = r.into_parts();
            return upgrade_to_h2(shared, st, io, rest.to_vec(), stream_1).await;
        }

        let conn_hdr = header(&headers, "connection").map(str::to_ascii_lowercase);
        let keep_alive_10 = version == Some(0)
            && conn_hdr
                .as_deref()
                .is_some_and(|c| c.contains("keep-alive"));
        if conn_hdr.as_deref().is_some_and(|c| c.contains("close"))
            || (version == Some(0) && !keep_alive_10)
            || served >= persona.max_requests_per_connection
        {
            close = true;
        }

        let fetch_url = url_to_fetch(st.ctx.tls, &host, port, &target);
        let (outgoing, answer) = decide(
            shared,
            st,
            &method,
            &host,
            &target,
            fetch_url.as_deref(),
            &headers,
            &body,
            &mut notes,
        )
        .await;
        let head_only = method.eq_ignore_ascii_case("HEAD");
        let bytes = render(shared, &outgoing, head_only, close, keep_alive_10 && !close);
        let write_ok = r.write_all(&bytes).await.is_ok();

        let summary = format!("{method} {}", truncate_str(&format!("{host}{target}"), 512));
        let mut v = shared.verdict(st, Protocol::Http, summary, answer);
        v.bytes_in = st.counters.inbound().saturating_sub(in_before);
        v.bytes_out = st.counters.outbound().saturating_sub(out_before);
        v.payload = body_summary;
        v.notes = notes;
        shared.emit(FakeNetEvent::Verdict(v));
        if close || !write_ok {
            return HttpExit::Done;
        }
    }
}

/// The DNS query of a DoH request, if `path` is a DoH path: `Ok(None)` when it is not DoH,
/// `Err(why)` when it is DoH but unusable.
fn doh_query(
    persona: &HttpPersona,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &Body,
) -> Result<Option<Vec<u8>>, String> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if !persona.doh.paths.iter().any(|p| p == path) {
        return Ok(None);
    }
    let max = persona.doh.max_message_bytes;
    if method.eq_ignore_ascii_case("GET") {
        let param = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("dns="))
            .ok_or_else(|| "DoH GET without dns=".to_owned())?;
        // base64url without padding (RFC 8484 §4.1); 4/3 expansion bounds the decoded size.
        if param.len() > max.saturating_mul(4) / 3 + 4 {
            return Err("DoH query too large".into());
        }
        use base64::Engine as _;
        let q = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(param.trim_end_matches('='))
            .map_err(|_| "DoH dns= is not base64url".to_owned())?;
        return Ok(Some(q));
    }
    if method.eq_ignore_ascii_case("POST") {
        let ct_ok = header(headers, "content-type").is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/dns-message"))
        });
        if !ct_ok {
            return Err("DoH POST without application/dns-message".into());
        }
        return match body {
            Body::Data(d, _) if d.len() <= max => Ok(Some(d.clone())),
            Body::Data(..) | Body::TooLarge(_) => Err("DoH query too large".into()),
            _ => Err("DoH POST without a body".into()),
        };
    }
    Err(format!("DoH with method {method}"))
}

/// The response to one request (both HTTP versions): rule, fetch or DoH.
#[allow(clippy::too_many_arguments)]
async fn decide(
    shared: &Shared,
    st: &ConnState,
    method: &str,
    host: &str,
    target: &str,
    fetch_url: Option<&str>,
    headers: &[(String, String)],
    body: &Body,
    notes: &mut Vec<String>,
) -> (Outgoing, Answer) {
    let persona = &shared.cfg.http;
    match body {
        Body::TooLarge(_) => return (from_spec(&persona.payload_too_large), Answer::Sinkholed),
        Body::Malformed(_) => return (from_spec(&persona.bad_request), Answer::Sinkholed),
        _ => {}
    }
    match doh_query(persona, method, target, headers, body) {
        Ok(None) => {}
        Ok(Some(query)) => {
            let out = shared.dns.respond(&query, rsh_base::Transport::Tcp);
            let response = out.response.clone().unwrap_or_default();
            let sent = response.len() as u64;
            let mut ctx = st.ctx_now(shared);
            ctx.transport = rsh_base::Transport::Tcp;
            let answer = out.answer.clone();
            crate::server::emit_dns_ctx(shared, ctx, &query, out, sent);
            notes.push("dns over https".into());
            if response.is_empty() {
                return (from_spec(&persona.bad_request), answer);
            }
            let reply = Outgoing {
                status: 200,
                reason: "OK".into(),
                headers: persona
                    .doh
                    .headers
                    .iter()
                    .map(|h| (h.name.clone(), h.value.clone()))
                    .collect(),
                body: Bytes::from(response),
            };
            return (reply, answer);
        }
        Err(why) => {
            notes.push(why);
            return (from_spec(&persona.bad_request), Answer::Sinkholed);
        }
    }
    let (spec, may_fetch) = persona.select(method, host, rule_path(target));
    let mut out = from_spec(spec);
    let mut answer = Answer::Sinkholed;
    if may_fetch
        && method.eq_ignore_ascii_case("GET")
        && shared.fetch.is_enabled_for(st.ctx.session.as_ref())
    {
        let Some(url) = fetch_url else {
            notes.push("fetch refused: request does not name a URL".into());
            return (out, answer);
        };
        let req = FetchRequest {
            url: url.to_owned(),
            session: st.ctx.session.clone(),
            client: st.ctx.client,
        };
        match shared.fetch.fetch(req, &st.ctx_now(shared)).await {
            FetchOutcome::Fetched(obj) => {
                answer = Answer::Fetched {
                    url: obj.url.clone(),
                    final_url: obj.final_url.clone(),
                    status: obj.status,
                    sha256: obj.sha256.clone(),
                    size: obj.body.len() as u64,
                };
                out = Outgoing {
                    status: obj.status,
                    reason: obj.reason.clone(),
                    headers: obj.replay_headers.clone(),
                    body: obj.body.clone(),
                };
            }
            FetchOutcome::Refused(why) => notes.push(format!("fetch refused: {why}")),
        }
    }
    (out, answer)
}

async fn malformed(
    shared: &Shared,
    st: &ConnState,
    r: &mut LineIo,
    raw: Vec<u8>,
    why: &str,
    respond: bool,
) {
    let record = HttpRequestRecord {
        method: String::new(),
        target: String::new(),
        version: None,
        host: None,
        headers: Vec::new(),
        head_raw: raw.clone(),
        body: None,
        malformed: Some(why.to_owned()),
    };
    shared.emit(FakeNetEvent::HttpRequest {
        ctx: st.ctx_now(shared),
        request: record,
    });
    shared.anomaly(
        st,
        Protocol::Http,
        crate::events::AnomalyKind::Malformed,
        why,
    );
    if respond {
        let out = from_spec(&shared.cfg.http.bad_request);
        let bytes = render(shared, &out, false, true, false);
        let _ = r.write_all(&bytes).await;
    }
    let mut v = shared.verdict(
        st,
        Protocol::Http,
        format!("malformed request: {why}"),
        Answer::Refused {
            reason: why.to_owned(),
        },
    );
    v.payload = Some(shared.summarize(&raw, raw.len() as u64));
    shared.emit(FakeNetEvent::Verdict(v));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_port_split() {
        assert_eq!(
            split_host_port("a.example:8080", 80),
            ("a.example".into(), 8080)
        );
        assert_eq!(split_host_port("a.example", 80), ("a.example".into(), 80));
        assert_eq!(
            split_host_port("[2001:db8::1]:8443", 443),
            ("2001:db8::1".into(), 8443)
        );
        assert_eq!(
            split_host_port("2001:db8::1", 443),
            ("2001:db8::1".into(), 443)
        );
    }

    fn asking(extra: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut h = vec![
            ("Host", "a.example"),
            ("Connection", "Upgrade, HTTP2-Settings"),
            ("Upgrade", "h2c"),
            ("HTTP2-Settings", "AAMAAABkAAQAoAAAAAIAAAAA"),
        ];
        h.extend_from_slice(extra);
        h.iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn only_a_proper_h2c_request_is_upgraded() {
        let frame = upgrade_stream("GET", "http://a.example/x?q=1", &asking(&[("X-A", "b")]))
            .expect("upgrade");
        assert_eq!(&frame[3..9], &[1, 5, 0, 0, 0, 1]);
        assert_eq!(
            usize::from(frame[2]) + (usize::from(frame[1]) << 8),
            frame.len() - 9
        );
        let block = String::from_utf8_lossy(&frame[9..]);
        for part in [":method", "GET", "/x?q=1", ":authority", "a.example", "x-a"] {
            assert!(block.contains(part), "{part} in {block:?}");
        }
        for absent in ["connection", "upgrade", "http2-settings", "\u{4}host"] {
            assert!(!block.contains(absent), "{absent} in {block:?}");
        }

        let without = |name: &str| -> Vec<(String, String)> {
            asking(&[]).into_iter().filter(|(n, _)| n != name).collect()
        };
        for name in ["Connection", "Upgrade", "HTTP2-Settings"] {
            assert_eq!(upgrade_stream("GET", "/", &without(name)), None, "{name}");
        }
        for (name, value) in [
            ("HTTP2-Settings", "!!"),
            ("HTTP2-Settings", "AAMA"),
            ("Upgrade", "websocket"),
            ("Connection", "upgrade"),
        ] {
            let mut h = without(name);
            h.push((name.to_string(), value.to_string()));
            assert_eq!(upgrade_stream("GET", "/", &h), None, "{name}: {value}");
        }
        // Two settings headers, or a head too large for one frame.
        let twice = asking(&[("HTTP2-Settings", "")]);
        assert_eq!(upgrade_stream("GET", "/", &twice), None);
        let huge = "a".repeat(20_000);
        assert_eq!(upgrade_stream("GET", "/", &asking(&[("X-A", &huge)])), None);
    }

    proptest::proptest! {
        #[test]
        fn upgrade_frames_are_well_formed(
            method in "\\PC{0,20}",
            target in "\\PC{0,200}",
            name in "[a-zA-Z0-9-]{1,40}",
            value in "\\PC{0,300}",
        ) {
            let headers = asking(&[(&name, &value)]);
            if let Some(frame) = upgrade_stream(&method, &target, &headers) {
                let length = usize::from(frame[0]) << 16
                    | usize::from(frame[1]) << 8
                    | usize::from(frame[2]);
                proptest::prop_assert_eq!(length, frame.len() - 9);
                proptest::prop_assert!(length <= H2_DEFAULT_FRAME);
            }
        }
    }

    #[test]
    fn rules_match() {
        let rule = HttpRule {
            methods: vec!["get".into()],
            path_suffixes: vec![".EXE".into()],
            ..HttpRule::default()
        };
        assert!(rule.matches("GET", "x", "/a/b/payload.exe"));
        assert!(!rule.matches("POST", "x", "/a/b/payload.exe"));
        assert!(!rule.matches("GET", "x", "/a/b/payload.dll"));
        let host_rule = HttpRule {
            hosts: vec![NamePattern::parse("*.example.net")],
            ..HttpRule::default()
        };
        assert!(host_rule.matches("GET", "cdn.example.net", "/"));
        assert!(!host_rule.matches("GET", "example.org", "/"));
    }
}
