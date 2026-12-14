//! Catch-all HTTP/1.x sink: records every request byte for byte and answers from the
//! persona's rules, or with content retrieved by the fetch proxy when policy allows.

use std::time::Duration;

use bytes::Bytes;
use rsh_base::BoxedIo;
use serde::{Deserialize, Serialize};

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
        let absolute = target.starts_with("http://") || target.starts_with("https://");
        let host = if absolute {
            url::Url::parse(&target)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
        } else {
            host_header
                .as_deref()
                .map(|h| split_host_port(h, default_port).0)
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

        let path = target.split('?').next().unwrap_or("").to_owned();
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

        let mut answer = Answer::Sinkholed;
        let outgoing = match &body {
            Body::TooLarge(_) => from_spec(&persona.payload_too_large),
            Body::Malformed(_) => from_spec(&persona.bad_request),
            _ => {
                let (spec, may_fetch) = persona.select(&method, &host, &path);
                let mut out = from_spec(spec);
                if may_fetch && method.eq_ignore_ascii_case("GET") && shared.fetch.is_enabled() {
                    let req = FetchRequest {
                        url: url_for_record.clone(),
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
                out
            }
        };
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
