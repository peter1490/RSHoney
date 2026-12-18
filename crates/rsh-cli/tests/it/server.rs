//! An in-process HTTP/1.1 server on 127.0.0.1:0 for the tests. It records every request,
//! matches it to a contract operation and lists what does not conform to the contract
//! (unknown route, parameters, missing If-Match or credential, body outside its schema).
//! Replies come from a handler and may be well-formed JSON, raw bytes, a hang or a close.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use rsh_cli::contract::schema::coerce;
use rsh_cli::contract::{ParamIn, contract};

/// A request as received.
#[derive(Clone, Debug)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Matched operation.
    pub op: Option<String>,
    /// Departures from the contract.
    pub violations: Vec<String>,
}

impl Recorded {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn query_value(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    pub fn is_change(&self) -> bool {
        self.method != "GET" && self.method != "HEAD"
    }

    pub fn op(&self) -> &str {
        self.op.as_deref().unwrap_or("")
    }
}

/// What the server answers.
#[allow(dead_code)]
pub enum Reply {
    /// JSON with a status and extra headers.
    Json(u16, Value, Vec<(String, String)>),
    /// A problem document.
    Problem(u16, String, Vec<(String, String)>),
    /// Any media type.
    Bytes(u16, String, Vec<u8>, Vec<(String, String)>),
    /// Bytes written verbatim, then the connection is closed.
    Raw(Vec<u8>),
    /// Read the request, wait, close without answering.
    Hang(Duration),
    /// Close without answering.
    Close,
}

pub fn json(status: u16, v: Value) -> Reply {
    Reply::Json(status, v, Vec::new())
}

pub fn problem(status: u16, code: &str) -> Reply {
    Reply::Problem(status, code.to_owned(), Vec::new())
}

type Handler = dyn Fn(&Recorded) -> Reply + Send + Sync;

pub struct Server {
    pub addr: SocketAddr,
    log: Arc<Mutex<Vec<Recorded>>>,
    stop: Arc<tokio::sync::Notify>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.notify_one();
    }
}

impl Server {
    pub fn start(handler: impl Fn(&Recorded) -> Reply + Send + Sync + 'static) -> Server {
        let handler: Arc<Handler> = Arc::new(handler);
        let log = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(tokio::sync::Notify::new());
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        std_listener.set_nonblocking(true).expect("nonblocking");
        let addr = std_listener.local_addr().expect("addr");
        let (l2, s2) = (log.clone(), stop.clone());
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            rt.block_on(async move {
                let listener = TcpListener::from_std(std_listener).expect("listener");
                loop {
                    tokio::select! {
                        _ = s2.notified() => break,
                        acc = listener.accept() => {
                            let Ok((sock, _)) = acc else { continue };
                            let (h, l) = (handler.clone(), l2.clone());
                            tokio::spawn(async move { serve(sock, h, l).await });
                        }
                    }
                }
            });
        });
        Server { addr, log, stop }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.log.lock().expect("log").clone()
    }

    pub fn count_op(&self, op: &str) -> usize {
        self.requests().iter().filter(|r| r.op() == op).count()
    }

    pub fn changes(&self) -> Vec<Recorded> {
        self.requests()
            .into_iter()
            .filter(Recorded::is_change)
            .collect()
    }

    /// Every request matched an operation and conformed to the contract.
    pub fn assert_valid(&self) {
        for r in self.requests() {
            assert!(r.op.is_some(), "no operation for {} {}", r.method, r.path);
            assert!(
                r.violations.is_empty(),
                "{} {}: {:?}",
                r.method,
                r.path,
                r.violations
            );
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

async fn serve(mut sock: TcpStream, handler: Arc<Handler>, log: Arc<Mutex<Vec<Recorded>>>) {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 16 * 1024];
    loop {
        let head_end = loop {
            if let Some(i) = find(&buf, b"\r\n\r\n") {
                break i;
            }
            if buf.len() > 256 * 1024 {
                return;
            }
            match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let mut lines = head.split("\r\n");
        let request_line = lines.next().unwrap_or("");
        let mut parts = request_line.split(' ');
        let method = parts.next().unwrap_or("").to_owned();
        let target = parts.next().unwrap_or("").to_owned();
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
            .collect();
        let len: usize = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(0);
        let mut rest = buf.split_off(head_end + 4);
        while rest.len() < len {
            match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => rest.extend_from_slice(&tmp[..n]),
            }
        }
        buf = rest.split_off(len);
        let body = rest;
        let (path, raw_query) = match target.split_once('?') {
            Some((p, q)) => (p.to_owned(), q.to_owned()),
            None => (target.clone(), String::new()),
        };
        let query: Vec<(String, String)> = url::form_urlencoded::parse(raw_query.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let mut rec = Recorded {
            method,
            path,
            query,
            headers,
            body,
            op: None,
            violations: Vec::new(),
        };
        validate(&mut rec);
        let reply = handler(&rec);
        log.lock().expect("log").push(rec);
        let (status, ctype, payload, extra) = match reply {
            Reply::Raw(b) => {
                let _ = sock.write_all(&b).await;
                let _ = sock.shutdown().await;
                return;
            }
            Reply::Hang(d) => {
                tokio::time::sleep(d).await;
                return;
            }
            Reply::Close => return,
            Reply::Json(s, v, h) => (
                s,
                "application/json".to_owned(),
                serde_json::to_vec(&v).unwrap_or_default(),
                h,
            ),
            Reply::Problem(s, code, h) => {
                let doc = serde_json::json!({"type": format!("urn:rshoney:problem:{code}"), "title": "Illustrative problem.",
                    "status": s, "code": code, "detail": format!("test server: {code}"), "request_id": "req_test"});
                (
                    s,
                    "application/problem+json".to_owned(),
                    serde_json::to_vec(&doc).unwrap_or_default(),
                    h,
                )
            }
            Reply::Bytes(s, t, b, h) => (s, t, b, h),
        };
        let mut out = format!(
            "HTTP/1.1 {status} X\r\ncontent-length: {}\r\n",
            payload.len()
        );
        if status != 204 {
            out.push_str(&format!("content-type: {ctype}\r\n"));
        }
        for (k, v) in extra {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        out.push_str("\r\n");
        let mut bytes = out.into_bytes();
        if status != 204 {
            bytes.extend_from_slice(&payload);
        }
        if sock.write_all(&bytes).await.is_err() {
            return;
        }
    }
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(v) = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A route match: literal segments matched, the operation, its path parameters.
type Candidate<'a> = (
    usize,
    &'a rsh_cli::contract::Operation,
    Vec<(String, String)>,
);

/// Matches the request to an operation and records departures from the contract.
fn validate(r: &mut Recorded) {
    let c = contract().expect("contract");
    let v = c.validator();
    let segs: Vec<&str> = r.path.trim_start_matches('/').split('/').collect();
    let mut best: Option<Candidate<'_>> = None;
    for op in c.ops.values() {
        if op.method != r.method {
            continue;
        }
        let tpl: Vec<&str> = op.path.trim_start_matches('/').split('/').collect();
        if tpl.len() != segs.len() {
            continue;
        }
        let mut literal = 0;
        let mut params = Vec::new();
        let mut ok = true;
        for (t, s) in tpl.iter().zip(&segs) {
            if t.starts_with('{') && t.ends_with('}') {
                if s.is_empty() {
                    ok = false;
                    break;
                }
                params.push((t[1..t.len() - 1].to_owned(), decode(s)));
            } else if t == s {
                literal += 1;
            } else {
                ok = false;
                break;
            }
        }
        if ok && best.as_ref().is_none_or(|(l, _, _)| literal > *l) {
            best = Some((literal, op, params));
        }
    }
    let Some((_, op, params)) = best else {
        r.violations.push("no such route".into());
        return;
    };
    r.op = Some(op.id.clone());
    for (k, val) in &params {
        if let Some(p) = op.param(ParamIn::Path, k) {
            for e in v.validate(&p.schema, &coerce(&v, &p.schema, val)) {
                r.violations.push(format!("path {k}: {e}"));
            }
        }
    }
    for (k, val) in &r.query {
        match op.param(ParamIn::Query, k) {
            None => r.violations.push(format!("unknown query parameter {k}")),
            Some(p) => {
                for e in v.validate(&p.schema, &coerce(&v, &p.schema, val)) {
                    r.violations.push(format!("query {k}: {e}"));
                }
            }
        }
    }
    for p in op.params_in(ParamIn::Query) {
        if p.required && !r.query.iter().any(|(k, _)| k == &p.name) {
            r.violations.push(format!("missing query {}", p.name));
        }
    }
    if op.requires_if_match() && r.header("if-match").is_none() {
        r.violations.push("missing If-Match".into());
    }
    if op.access.kind != "public"
        && !r
            .header("authorization")
            .is_some_and(|a| a.starts_with("Bearer "))
    {
        r.violations.push("missing bearer credential".into());
    }
    match (&op.body, r.body.is_empty()) {
        (Some(schema), false) => {
            if r.header("content-type") != Some("application/json") {
                r.violations.push("body without application/json".into());
            }
            match serde_json::from_slice::<Value>(&r.body) {
                Ok(b) => {
                    for e in v.validate(schema, &b) {
                        r.violations.push(format!("body: {e}"));
                    }
                }
                Err(_) => r.violations.push("body is not JSON".into()),
            }
        }
        (Some(_), true) if op.body_required => r.violations.push("missing body".into()),
        (None, false) => r.violations.push("unexpected body".into()),
        _ => {}
    }
}
