//! Tolerant HTTP/1.x message-head parser and header-order fingerprints.

use serde::{Deserialize, Serialize};

use crate::FingerprintError;
use crate::fingerprint::{Fingerprint, FingerprintKind};
use crate::hashing::sha256_12;

/// Bounds for the head parser.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpLimits {
    /// Largest head considered (bytes up to and including the blank line).
    pub max_head_len: usize,
    /// Largest number of header fields kept.
    pub max_headers: usize,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            max_head_len: 64 * 1024,
            max_headers: 256,
        }
    }
}

/// The start line, split.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StartLine {
    /// `METHOD target VERSION`.
    Request {
        /// Method token as sent.
        method: String,
        /// Request target as sent.
        target: String,
        /// Version token as sent (`HTTP/1.1`), empty for HTTP/0.9-style lines.
        version: String,
    },
    /// `VERSION status reason`.
    Response {
        /// Version token as sent.
        version: String,
        /// Status code text as sent.
        status: String,
        /// Reason phrase as sent.
        reason: String,
    },
    /// Neither shape.
    Other {
        /// The line as sent (lossy).
        line: String,
    },
}

/// One header field, raw.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderField {
    /// Name bytes as sent (casing preserved).
    pub name: Vec<u8>,
    /// Value bytes, leading/trailing whitespace removed, continuation lines appended.
    pub value: Vec<u8>,
}

impl HeaderField {
    /// Name as lossy UTF-8.
    pub fn name_str(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }

    /// Value as lossy UTF-8.
    pub fn value_str(&self) -> String {
        String::from_utf8_lossy(&self.value).into_owned()
    }
}

/// A parsed message head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpHead {
    /// The start line.
    pub start: StartLine,
    /// Header fields in wire order.
    pub headers: Vec<HeaderField>,
    /// No blank line was found (head truncated or still arriving).
    pub incomplete: bool,
    /// Oddities: bare LF, lines without a colon, folded lines, whitespace before colon.
    pub anomalies: Vec<String>,
}

impl HttpHead {
    /// First header with this name (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&HeaderField> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name.as_bytes()))
    }

    /// Header names in wire order.
    pub fn names(&self) -> Vec<&[u8]> {
        self.headers.iter().map(|h| h.name.as_slice()).collect()
    }
}

fn trim(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|c| !matches!(c, b' ' | b'\t'))
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| !matches!(c, b' ' | b'\t'))
        .map_or(start, |p| p.saturating_add(1));
    b.get(start..end.max(start)).unwrap_or(&[])
}

fn split_start(line: &[u8]) -> StartLine {
    let text = String::from_utf8_lossy(line).into_owned();
    let mut parts = text.splitn(3, ' ');
    let a = parts.next().unwrap_or("").to_owned();
    let b = parts.next().unwrap_or("").to_owned();
    let c = parts.next().unwrap_or("").to_owned();
    if a.starts_with("HTTP/") {
        StartLine::Response {
            version: a,
            status: b,
            reason: c,
        }
    } else if !a.is_empty() && !b.is_empty() && a.bytes().all(|x| x.is_ascii_graphic()) {
        StartLine::Request {
            method: a,
            target: b,
            version: c,
        }
    } else {
        StartLine::Other { line: text }
    }
}

/// Parses an HTTP/1.x request or response head. Accepts CRLF or bare LF line endings, keeps
/// header names byte-exact, and never fails on malformed lines (they are reported).
pub fn parse_head(bytes: &[u8], limits: &HttpLimits) -> Result<HttpHead, FingerprintError> {
    let window = bytes
        .get(..bytes.len().min(limits.max_head_len))
        .unwrap_or(bytes);
    if window.is_empty() {
        return Err(FingerprintError::Truncated("empty HTTP head"));
    }
    let mut anomalies = Vec::new();
    let mut lines = window.split(|b| *b == b'\n').peekable();
    let mut bare_lf = false;
    let mut strip = |l: &[u8]| -> Vec<u8> {
        match l.strip_suffix(b"\r") {
            Some(s) => s.to_vec(),
            None => {
                bare_lf = true;
                l.to_vec()
            }
        }
    };
    // Skip leading empty lines (tolerated by servers per RFC 9112 §2.2).
    let mut start = Vec::new();
    for l in lines.by_ref() {
        let l = strip(l);
        if !l.is_empty() {
            start = l;
            break;
        }
    }
    let mut headers: Vec<HeaderField> = Vec::new();
    let mut incomplete = true;
    while let Some(raw) = lines.next() {
        if lines.peek().is_none() {
            // Text after the last LF: an unterminated (possibly cut) line. Not kept.
            if !raw.is_empty() {
                anomalies.push("last header line incomplete".into());
            }
            break;
        }
        let line = strip(raw);
        if line.is_empty() {
            incomplete = false;
            break;
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            anomalies.push("obsolete line folding".into());
            if let Some(last) = headers.last_mut() {
                last.value.push(b' ');
                last.value.extend_from_slice(trim(&line));
            }
            continue;
        }
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            anomalies.push("header line without colon".into());
            continue;
        };
        if headers.len() >= limits.max_headers {
            anomalies.push("header count limit reached".into());
            break;
        }
        let name = line.get(..colon).unwrap_or(&[]);
        if name.last().is_some_and(|b| matches!(b, b' ' | b'\t')) {
            anomalies.push("whitespace before colon".into());
        }
        let value = line.get(colon.saturating_add(1)..).unwrap_or(&[]);
        headers.push(HeaderField {
            name: name.to_vec(),
            value: trim(value).to_vec(),
        });
    }
    if bare_lf {
        anomalies.push("bare LF line ending".into());
    }
    if bytes.len() > limits.max_head_len && incomplete {
        anomalies.push("head longer than limit".into());
    }
    Ok(HttpHead {
        start: split_start(&start),
        headers,
        incomplete,
        anomalies,
    })
}

/// Header order and casing digests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderOrder {
    /// Number of names.
    pub count: usize,
    /// Names lower-cased, in order, joined by `,` (the order pre-image).
    pub order_string: String,
    /// Names exactly as sent, in order, joined by `,` (the casing pre-image).
    pub casing_string: String,
    /// SHA-256/12 of `order_string`: equal for clients sending the same names in the same
    /// order whatever their casing.
    pub order_hash: String,
    /// SHA-256/12 of `casing_string`: also distinguishes casing.
    pub casing_hash: String,
}

impl HeaderOrder {
    /// `order_hash` and `casing_hash` joined by `_`: the compared value.
    pub fn value(&self) -> String {
        format!("{}_{}", self.order_hash, self.casing_hash)
    }
}

/// Computes header-order digests from names in wire order. Hashes are taken over the exact
/// bytes (lossless for non-UTF-8 names).
pub fn header_order<N: AsRef<[u8]>>(names: &[N]) -> HeaderOrder {
    let mut exact: Vec<u8> = Vec::new();
    let mut lower: Vec<u8> = Vec::new();
    for (i, n) in names.iter().enumerate() {
        if i > 0 {
            exact.push(b',');
            lower.push(b',');
        }
        exact.extend_from_slice(n.as_ref());
        lower.extend(n.as_ref().iter().map(u8::to_ascii_lowercase));
    }
    HeaderOrder {
        count: names.len(),
        order_hash: sha256_12(&lower),
        casing_hash: sha256_12(&exact),
        order_string: String::from_utf8_lossy(&lower).into_owned(),
        casing_string: String::from_utf8_lossy(&exact).into_owned(),
    }
}

/// HTTP client fingerprint from a request head (details: `order_string`, `count`, `method`,
/// `version`, `user_agent`, `accept_encoding`, `accept_language`, `anomalies`).
pub fn http_client_fingerprint(head: &HttpHead) -> Fingerprint {
    let o = header_order(&head.names());
    let (method, version) = match &head.start {
        StartLine::Request {
            method, version, ..
        } => (Some(method.clone()), Some(version.clone())),
        _ => (None, None),
    };
    let hv = |n: &str| head.header(n).map(HeaderField::value_str);
    Fingerprint::new(
        FingerprintKind::HttpClientHeaders,
        o.value(),
        Some(o.casing_string.clone()),
    )
    .with_detail("order_string", o.order_string)
    .with_detail("count", o.count)
    .with_detail("method", method)
    .with_detail("version", version)
    .with_detail("user_agent", hv("user-agent"))
    .with_detail("accept_encoding", hv("accept-encoding"))
    .with_detail("accept_language", hv("accept-language"))
    .with_detail("anomalies", head.anomalies.clone())
}

/// HTTP server header-order fingerprint from a response head, for lab comparison (details:
/// `order_string`, `count`, `status`, `version`, `server`, `anomalies`).
pub fn http_server_fingerprint(head: &HttpHead) -> Fingerprint {
    let o = header_order(&head.names());
    let (status, version) = match &head.start {
        StartLine::Response {
            status, version, ..
        } => (Some(status.clone()), Some(version.clone())),
        _ => (None, None),
    };
    Fingerprint::new(
        FingerprintKind::HttpServerHeaders,
        o.value(),
        Some(o.casing_string.clone()),
    )
    .with_detail("order_string", o.order_string)
    .with_detail("count", o.count)
    .with_detail("status", status)
    .with_detail("version", version)
    .with_detail("server", head.header("server").map(HeaderField::value_str))
    .with_detail("anomalies", head.anomalies.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_request_head() {
        let raw = b"GET /x HTTP/1.1\r\nHost: a\r\nUser-Agent: curl/8\r\naccept: */*\r\n\r\nBODY";
        let h = parse_head(raw, &HttpLimits::default()).expect("parse");
        assert!(!h.incomplete);
        assert_eq!(h.names(), vec![&b"Host"[..], b"User-Agent", b"accept"]);
        assert!(matches!(h.start, StartLine::Request { ref method, .. } if method == "GET"));
        assert_eq!(
            h.header("user-agent")
                .map(HeaderField::value_str)
                .as_deref(),
            Some("curl/8")
        );
        assert!(h.anomalies.is_empty(), "{:?}", h.anomalies);
    }

    #[test]
    fn tolerates_malformed_lines() {
        let raw = b"HTTP/1.0 200 OK\nServer: x\n folded\nbroken line\nX-A : 1\n";
        let h = parse_head(raw, &HttpLimits::default()).expect("parse");
        assert!(h.incomplete);
        assert_eq!(h.headers.len(), 2);
        assert_eq!(
            h.headers.first().map(HeaderField::value_str).as_deref(),
            Some("x folded")
        );
        assert!(h.anomalies.iter().any(|a| a.contains("bare LF")));
        assert!(h.anomalies.iter().any(|a| a.contains("without colon")));
        assert!(
            h.anomalies
                .iter()
                .any(|a| a.contains("whitespace before colon"))
        );
    }

    #[test]
    fn order_ignores_case_casing_does_not() {
        let a = header_order(&["Host", "User-Agent"]);
        let b = header_order(&["host", "user-agent"]);
        assert_eq!(a.order_hash, b.order_hash);
        assert_ne!(a.casing_hash, b.casing_hash);
        assert_eq!(a.casing_string, "Host,User-Agent");
        // Hand-derived: SHA-256("host,user-agent") truncated to 12 hex digits.
        assert_eq!(a.order_hash, crate::hashing::sha256_12(b"host,user-agent"));
    }
}
