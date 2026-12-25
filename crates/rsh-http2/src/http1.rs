//! Minimal, bounded HTTP/1 request-head handling: detecting an HTTP/1 request on an HTTP/2
//! endpoint and recognising an `Upgrade: h2c` request (RFC 7540 §3.2).
//!
//! This is not an HTTP/1 server: it only reads enough to decide between upgrade and the
//! persona's rejection, and keeps the raw bytes for telemetry.

use base64::Engine as _;
use bytes::Bytes;

use crate::frame::{PREFACE, SettingEntry, SettingId};

/// Classification of the first bytes of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sniff {
    /// More bytes are needed.
    Undecided,
    /// The 24-byte client preface.
    Preface,
    /// The start of an HTTP/1 request line (`TOKEN SP`).
    Http1,
    /// Neither.
    Garbage,
}

pub(crate) fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Classifies `buf`, the bytes received so far.
pub fn sniff(buf: &[u8]) -> Sniff {
    let n = buf.len().min(PREFACE.len());
    if buf.get(..n) == PREFACE.get(..n) {
        return if n == PREFACE.len() {
            Sniff::Preface
        } else {
            Sniff::Undecided
        };
    }
    // Not the preface: an HTTP/1 request starts with a method token and a space.
    for (i, &b) in buf.iter().enumerate() {
        if b == b' ' {
            return if i > 0 { Sniff::Http1 } else { Sniff::Garbage };
        }
        if !is_tchar(b) || i >= 32 {
            return Sniff::Garbage;
        }
    }
    Sniff::Undecided
}

/// Index just past the end of the head (`\r\n\r\n` or a bare `\n\n`), if present.
pub fn head_end(buf: &[u8]) -> Option<usize> {
    head_end_from(buf, 0)
}

/// [`head_end`] when no head is known to end in an empty line that starts before `from`.
pub(crate) fn head_end_from(buf: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    while let Some(&b) = buf.get(i) {
        if b == b'\n' {
            if buf.get(i + 1) == Some(&b'\n') {
                return Some(i + 2);
            }
            if buf.get(i + 1) == Some(&b'\r') && buf.get(i + 2) == Some(&b'\n') {
                return Some(i + 3);
            }
        }
        i += 1;
    }
    None
}

/// A parsed HTTP/1 request head. Values are raw; names keep their casing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Http1Head {
    pub raw: Bytes,
    pub method: Bytes,
    pub target: Bytes,
    pub version: Bytes,
    pub headers: Vec<(Bytes, Bytes)>,
}

fn trim(s: &[u8]) -> &[u8] {
    let start = s
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\r'))
        .unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t' | b'\r'))
        .map_or(start, |p| p + 1);
    s.get(start..end.max(start)).unwrap_or_default()
}

/// Parses as much of a request head as is well formed. The request line is split on
/// spaces; header lines without a colon are skipped.
pub fn parse_head(raw: Bytes) -> Http1Head {
    let mut lines = raw.split(|&b| b == b'\n');
    let line = trim(lines.next().unwrap_or_default());
    let mut parts = line.splitn(3, |&b| b == b' ');
    let method = Bytes::copy_from_slice(parts.next().unwrap_or_default());
    let target = Bytes::copy_from_slice(parts.next().unwrap_or_default());
    let version = Bytes::copy_from_slice(trim(parts.next().unwrap_or_default()));
    let mut headers = Vec::new();
    for l in lines {
        let l = trim(l);
        if l.is_empty() {
            continue;
        }
        if let Some(colon) = l.iter().position(|&b| b == b':') {
            let (n, v) = l.split_at(colon);
            headers.push((
                Bytes::copy_from_slice(n),
                Bytes::copy_from_slice(trim(v.get(1..).unwrap_or_default())),
            ));
        }
    }
    Http1Head {
        raw,
        method,
        target,
        version,
        headers,
    }
}

impl Http1Head {
    /// Values of every field with this name (ASCII case-insensitive).
    pub fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Bytes> + 'a {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
            .map(|(_, v)| v)
    }

    /// True if a comma-separated list field contains `token` (case-insensitive).
    pub fn has_token(&self, name: &str, token: &str) -> bool {
        self.values(name).any(|v| {
            v.split(|&b| b == b',')
                .any(|t| trim(t).eq_ignore_ascii_case(token.as_bytes()))
        })
    }
}

/// A valid `Upgrade: h2c` request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct H2cUpgrade {
    /// Settings decoded from `HTTP2-Settings`.
    pub settings: Vec<SettingEntry>,
    /// Declared body length (0 when absent).
    pub content_length: u64,
}

/// Recognises an h2c upgrade request: exactly one `HTTP2-Settings` field holding base64url
/// SETTINGS payload, `Upgrade` listing `h2c`, `Connection` listing `Upgrade` and
/// `HTTP2-Settings`, HTTP/1.1, and no `Transfer-Encoding`.
pub fn h2c_upgrade(head: &Http1Head) -> Option<H2cUpgrade> {
    if !head.version.eq_ignore_ascii_case(b"HTTP/1.1") {
        return None;
    }
    if !head.has_token("upgrade", "h2c")
        || !head.has_token("connection", "upgrade")
        || !head.has_token("connection", "http2-settings")
        || head.values("transfer-encoding").next().is_some()
    {
        return None;
    }
    let mut hs = head.values("http2-settings");
    let value = hs.next()?;
    if hs.next().is_some() {
        return None;
    }
    let mut encoded = trim(value);
    while let Some(rest) = encoded.strip_suffix(b"=") {
        encoded = rest;
    }
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(encoded))
        .ok()?;
    if payload.len() % 6 != 0 {
        return None;
    }
    let settings = payload
        .chunks_exact(6)
        .map(|c| SettingEntry {
            id: SettingId(u16::from_be_bytes([c[0], c[1]])),
            value: u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
        })
        .collect();
    let mut content_length = 0u64;
    for v in head.values("content-length") {
        let s = std::str::from_utf8(v).ok()?;
        let n: u64 = s.trim().parse().ok()?;
        content_length = n;
    }
    Some(H2cUpgrade {
        settings,
        content_length,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffing() {
        assert_eq!(sniff(b""), Sniff::Undecided);
        assert_eq!(sniff(b"PRI * HTTP/2.0\r\n"), Sniff::Undecided);
        assert_eq!(sniff(PREFACE), Sniff::Preface);
        assert_eq!(sniff(b"GET / HTTP/1.1\r\n"), Sniff::Http1);
        assert_eq!(sniff(b"PRI * HTTP/1.1\r\n"), Sniff::Http1);
        assert_eq!(sniff(b"GE"), Sniff::Undecided);
        assert_eq!(sniff(b"\x16\x03\x01"), Sniff::Garbage);
        assert_eq!(sniff(b" GET"), Sniff::Garbage);
        assert_eq!(sniff(&[b'A'; 40]), Sniff::Garbage);
    }

    #[test]
    fn head_parsing_and_upgrade() {
        let raw = b"GET /x HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, HTTP2-Settings\r\n\
                    Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\n";
        assert_eq!(head_end(raw), Some(raw.len()));
        assert_eq!(head_end(b"GET / HTTP/1.0\n\n"), Some(16));
        assert_eq!(head_end(b"GET / HTTP/1.0\r\n"), None);
        let h = parse_head(Bytes::copy_from_slice(raw));
        assert_eq!(h.method, "GET");
        assert_eq!(h.target, "/x");
        assert_eq!(h.version, "HTTP/1.1");
        assert_eq!(h.headers.len(), 4);
        let up = h2c_upgrade(&h).expect("upgrade");
        assert_eq!(
            up.settings,
            vec![
                SettingEntry {
                    id: SettingId(3),
                    value: 100
                },
                SettingEntry {
                    id: SettingId(4),
                    value: 0x4000_0000
                },
                SettingEntry {
                    id: SettingId(2),
                    value: 0
                }
            ]
        );
        let no = parse_head(Bytes::from_static(
            b"GET / HTTP/1.1\r\nUpgrade: h2c\r\n\r\n",
        ));
        assert_eq!(h2c_upgrade(&no), None);
        let garbage = parse_head(Bytes::from_static(b"\xff\xfe"));
        assert_eq!(garbage.method, &b"\xff\xfe"[..]);
    }
}
