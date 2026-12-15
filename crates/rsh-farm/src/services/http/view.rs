//! Building the profile runtime's request view from what the wire engines parsed, without
//! losing bytes: method, target and version exactly as sent, every header line in order,
//! the decoded body and its length, and the parser's anomalies as labels.

use bytes::{Bytes, BytesMut};
use rsh_http::{Request, Unparseable};
use rsh_http2::H2Request;
use rsh_profile::HttpRequestView;

/// Most anomaly labels carried into a view.
const MAX_ANOMALIES: usize = 64;

/// The view of an HTTP/1 request.
pub fn from_h1(req: &Request) -> HttpRequestView {
    let head = &req.head;
    let mut view = HttpRequestView {
        method: head.method.bytes().clone(),
        target: head.target.bytes().clone(),
        version: head
            .version
            .as_ref()
            .map(|v| v.bytes().clone())
            .unwrap_or_default(),
        headers: Vec::with_capacity(head.headers.len()),
        body: req.body.data.bytes().clone(),
        body_length: u64::try_from(req.body.data.as_slice().len()).unwrap_or(u64::MAX),
        anomalies: Vec::new(),
    };
    for h in &head.headers {
        if h.has_colon {
            view.headers
                .push((h.name.bytes().clone(), h.value.bytes().clone()));
        } else {
            // A line without a colon: kept as a name with an empty value, and flagged.
            view.headers.push((h.raw.bytes().clone(), Bytes::new()));
            push_anomaly(&mut view, "header_without_colon".to_owned());
        }
        if h.folded {
            push_anomaly(&mut view, "folded_header".to_owned());
        }
    }
    for a in &req.anomalies {
        push_anomaly(&mut view, anomaly_label(a));
    }
    if !req.body.complete {
        push_anomaly(&mut view, "incomplete_body".to_owned());
    }
    view
}

/// The view of an exchange the HTTP/1 engine could not parse: the partial head when there
/// is one, else the first token of the raw bytes as the method.
pub fn from_unparseable(u: &Unparseable) -> HttpRequestView {
    let mut view = match &u.partial {
        Some(head) => HttpRequestView {
            method: head.method.bytes().clone(),
            target: head.target.bytes().clone(),
            version: head
                .version
                .as_ref()
                .map(|v| v.bytes().clone())
                .unwrap_or_default(),
            headers: head
                .headers
                .iter()
                .filter(|h| h.has_colon)
                .map(|h| (h.name.bytes().clone(), h.value.bytes().clone()))
                .collect(),
            ..HttpRequestView::default()
        },
        None => {
            let raw = u.raw.as_slice();
            let end = raw
                .iter()
                .position(|b| b.is_ascii_whitespace())
                .unwrap_or(raw.len())
                .min(64);
            HttpRequestView {
                method: Bytes::copy_from_slice(raw.get(..end).unwrap_or_default()),
                ..HttpRequestView::default()
            }
        }
    };
    let cause = serde_json::to_value(u.cause)
        .ok()
        .and_then(|v| v.get("cause").and_then(|c| c.as_str()).map(str::to_owned))
        .unwrap_or_else(|| "unparseable".to_owned());
    push_anomaly(&mut view, format!("unparseable:{cause}"));
    for a in &u.anomalies {
        push_anomaly(&mut view, anomaly_label(a));
    }
    view
}

fn push_anomaly(view: &mut HttpRequestView, label: String) {
    if view.anomalies.len() < MAX_ANOMALIES && !view.anomalies.contains(&label) {
        view.anomalies.push(label);
    }
}

/// A short label for an rsh-http anomaly (its serde tag).
pub fn anomaly_label(a: &rsh_http::Anomaly) -> String {
    match serde_json::to_value(a) {
        Ok(serde_json::Value::Object(m)) => m
            .get("kind")
            .or_else(|| m.get("type"))
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or_else(|| m.keys().next().cloned())
            .unwrap_or_else(|| "anomaly".to_owned()),
        Ok(serde_json::Value::String(s)) => s,
        _ => "anomaly".to_owned(),
    }
}

/// The view of an HTTP/2 request: pseudo-headers become method and target (`:path`), the
/// version is `HTTP/2`, regular fields follow in order with `:authority` as `host` first when
/// there is no `host` field.
pub fn from_h2(req: &H2Request) -> HttpRequestView {
    let mut method = Bytes::new();
    let mut path = Bytes::new();
    let mut authority = None;
    let mut headers = Vec::with_capacity(req.fields.len());
    for f in &req.fields {
        match f.name.as_ref() {
            b":method" => method = f.value.clone(),
            b":path" => path = f.value.clone(),
            b":authority" => authority = Some(f.value.clone()),
            n if n.first() == Some(&b':') => {}
            _ => headers.push((f.name.clone(), f.value.clone())),
        }
    }
    if let Some(a) = authority
        && !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(b"host"))
    {
        headers.insert(0, (Bytes::from_static(b"host"), a));
    }
    let mut view = HttpRequestView {
        method,
        target: path,
        version: Bytes::from_static(b"HTTP/2"),
        headers,
        body: req.body.clone(),
        body_length: u64::try_from(req.body.len()).unwrap_or(u64::MAX),
        anomalies: Vec::new(),
    };
    for v in &req.anomalies {
        let label = serde_json::to_value(v)
            .ok()
            .and_then(|j| j.get("kind").and_then(|k| k.as_str()).map(str::to_owned))
            .unwrap_or_else(|| "h2_violation".to_owned());
        push_anomaly(&mut view, label);
    }
    view
}

/// An HTTP/1.1 request for a twin, equivalent to an HTTP/2 request.
pub fn h2_to_h1_bytes(view: &HttpRequestView) -> Bytes {
    let mut out = BytesMut::new();
    out.extend_from_slice(&view.method);
    out.extend_from_slice(b" ");
    out.extend_from_slice(&view.target);
    out.extend_from_slice(b" HTTP/1.1\r\n");
    let mut has_len = false;
    for (n, v) in &view.headers {
        if n.eq_ignore_ascii_case(b"content-length") {
            has_len = true;
        }
        out.extend_from_slice(n);
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    if !has_len && !view.body.is_empty() {
        out.extend_from_slice(format!("content-length: {}\r\n", view.body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&view.body);
    out.freeze()
}
