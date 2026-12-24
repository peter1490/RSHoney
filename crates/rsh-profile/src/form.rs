//! The form of a request: what of it, besides method and target, a server's status and
//! connection handling depend on. HTTP version, `Connection`, `Host`, `Expect`, and the framing
//! and declared size of the body.
//!
//! A route that lists the forms it was captured for answers no other form: what a server does
//! with a request nobody captured is not known, so the request is a miss (FORMAT.md §4.7).

use bytes::Bytes;
use serde::{Deserialize, Serialize};

/// Longest `Connection` or `Expect` value told apart; a longer one is of no captured form.
const MAX_TOKENS: usize = 256;

/// What the `Host` header of a request looks like.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostForm {
    /// No `Host` header.
    #[default]
    Absent,
    /// One, with an empty value.
    Empty,
    /// One, naming a host (with or without a port).
    Name,
    /// One, holding an IP address (with or without a port).
    Address,
    /// One, holding neither.
    Other,
    /// More than one.
    Repeated,
}

/// The framing and declared size of a request body.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyForm {
    /// Neither `Content-Length` nor `Transfer-Encoding`.
    #[default]
    None,
    /// `Content-Length` within this range, ends included.
    Length {
        min: u64,
        /// Absent: no upper end.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max: Option<u64>,
    },
    /// `Transfer-Encoding: chunked`.
    Chunked,
    /// Any other framing: an unreadable or contradictory length, other transfer codings.
    Other,
}

/// One form of request.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormSpec {
    /// Version token, as sent.
    #[serde(with = "crate::lit::bytes_serde")]
    pub version: Bytes,
    /// What the `Connection` headers ask of the connection: `close` when one of their tokens
    /// says so, else `keep-alive` when one does, else absent (no such header, or only other
    /// options). A header naming `te` beside `keep-alive` is the same form as `keep-alive`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
    #[serde(default)]
    pub host: HostForm,
    /// Tokens of every `Expect` header, lower case, sorted, joined by `,`. Absent: the request
    /// has no such header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect: Option<String>,
    #[serde(default)]
    pub body: BodyForm,
}

/// What of a request's headers the form holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestShape {
    connection: Option<String>,
    host: HostForm,
    expect: Option<String>,
    body: Declared,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Declared {
    None,
    Length(u64),
    Chunked,
    Other,
}

fn values<'a>(headers: &'a [(Bytes, Bytes)], name: &'a str) -> impl Iterator<Item = &'a [u8]> {
    headers
        .iter()
        .filter(move |(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
        .map(|(_, v)| v.as_ref())
}

fn trim(v: &[u8]) -> &[u8] {
    v.trim_ascii()
}

/// The sorted, lower-cased tokens of every header of `name`; `None` without one.
fn tokens(headers: &[(Bytes, Bytes)], name: &str) -> Option<String> {
    let mut all: Vec<String> = Vec::new();
    let mut seen = false;
    let mut size = 0usize;
    for v in values(headers, name) {
        seen = true;
        size = size.saturating_add(v.len()).saturating_add(1);
        if size > MAX_TOKENS {
            // No captured form holds a NUL: a longer value matches none.
            return Some("\0".to_owned());
        }
        for t in v.split(|&b| b == b',') {
            let t = trim(t);
            if !t.is_empty() {
                all.push(String::from_utf8_lossy(t).to_ascii_lowercase());
            }
        }
    }
    all.sort();
    all.dedup();
    seen.then(|| all.join(","))
}

/// The persistence the `Connection` tokens ask for (RFC 9110 §7.6.1): `close` wins over
/// `keep-alive`, and every other option says nothing about it.
fn persistence(tokens: Option<String>) -> Option<String> {
    let all = tokens?;
    // Too long to be read: of no captured form.
    if all == "\0" {
        return Some(all);
    }
    ["close", "keep-alive"]
        .into_iter()
        .find(|want| all.split(',').any(|t| t == *want))
        .map(str::to_owned)
}

fn port(p: &[u8]) -> bool {
    p.is_empty() || (p.len() <= 5 && p.iter().all(u8::is_ascii_digit))
}

fn host_form(value: &[u8]) -> HostForm {
    let v = trim(value);
    if v.is_empty() {
        return HostForm::Empty;
    }
    let Ok(s) = std::str::from_utf8(v) else {
        return HostForm::Other;
    };
    if let Some(rest) = s.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return HostForm::Other;
        };
        let ok = after.is_empty() || after.strip_prefix(':').is_some_and(|p| port(p.as_bytes()));
        return if ok && addr.parse::<std::net::Ipv6Addr>().is_ok() {
            HostForm::Address
        } else {
            HostForm::Other
        };
    }
    let (name, p) = s.split_once(':').unwrap_or((s, ""));
    if !port(p.as_bytes()) || name.is_empty() {
        return HostForm::Other;
    }
    if name.parse::<std::net::Ipv4Addr>().is_ok() {
        return HostForm::Address;
    }
    let named = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && !name.starts_with('.')
        && !name.starts_with('-');
    if named {
        HostForm::Name
    } else {
        HostForm::Other
    }
}

fn declared(headers: &[(Bytes, Bytes)]) -> Declared {
    let coded = tokens(headers, "transfer-encoding");
    let mut lengths = values(headers, "content-length").map(trim);
    let first = lengths.next();
    if let Some(coding) = coded {
        return if first.is_none() && coding == "chunked" {
            Declared::Chunked
        } else {
            Declared::Other
        };
    }
    let Some(first) = first else {
        return Declared::None;
    };
    if lengths.any(|l| l != first) || first.is_empty() || !first.iter().all(u8::is_ascii_digit) {
        return Declared::Other;
    }
    std::str::from_utf8(first)
        .ok()
        .and_then(|s| s.parse().ok())
        .map_or(Declared::Other, Declared::Length)
}

impl RequestShape {
    /// What the `Host` header is.
    pub fn host(&self) -> HostForm {
        self.host
    }

    /// The shapes an HTTP/1.1 keep-alive request with the same header fields could have: what
    /// an HTTP/2 request is compared with (FORMAT.md §4.4). HTTP/2 has no `Connection`
    /// field, so there is one shape without it and one asking `keep-alive`. A body sent
    /// without a `Content-Length` (HTTP/2 frames it) counts as one of that length.
    pub(crate) fn as_keep_alive(&self, body_length: u64) -> [Self; 2] {
        let body = match self.body {
            Declared::None if body_length > 0 => Declared::Length(body_length),
            body => body,
        };
        let with = |connection: Option<String>| Self {
            connection,
            host: self.host,
            expect: self.expect.clone(),
            body,
        };
        [with(None), with(Some("keep-alive".to_owned()))]
    }

    /// Reads the shape from a request's header lines.
    pub fn of(headers: &[(Bytes, Bytes)]) -> Self {
        let mut hosts = values(headers, "host");
        let host = match (hosts.next(), hosts.next()) {
            (None, _) => HostForm::Absent,
            (Some(v), None) => host_form(v),
            (Some(_), Some(_)) => HostForm::Repeated,
        };
        Self {
            connection: persistence(tokens(headers, "connection")),
            host,
            expect: tokens(headers, "expect"),
            body: declared(headers),
        }
    }
}

impl FormSpec {
    /// The form of a request with these version and headers. `body_classes` are the upper
    /// bounds of the body size classes, ascending: with `[0, 1024]` the classes are 0, 1 to
    /// 1024, and 1025 and more.
    pub fn of(version: &Bytes, headers: &[(Bytes, Bytes)], body_classes: &[u64]) -> Self {
        let shape = RequestShape::of(headers);
        let body = match shape.body {
            Declared::None => BodyForm::None,
            Declared::Chunked => BodyForm::Chunked,
            Declared::Other => BodyForm::Other,
            Declared::Length(n) => {
                let max = body_classes.iter().copied().find(|&bound| n <= bound);
                let min = body_classes
                    .iter()
                    .copied()
                    .rfind(|&bound| bound < n)
                    .map_or(0, |bound| bound.saturating_add(1));
                BodyForm::Length { min, max }
            }
        };
        Self {
            version: version.clone(),
            connection: shape.connection,
            host: shape.host,
            expect: shape.expect,
            body,
        }
    }

    /// Whether a request with this version and shape is of this form.
    pub fn holds(&self, version: &[u8], shape: &RequestShape) -> bool {
        self.version.as_ref() == version
            && self.connection == shape.connection
            && self.host == shape.host
            && self.expect == shape.expect
            && match (self.body, shape.body) {
                (BodyForm::None, Declared::None)
                | (BodyForm::Chunked, Declared::Chunked)
                | (BodyForm::Other, Declared::Other) => true,
                (BodyForm::Length { min, max }, Declared::Length(n)) => {
                    n >= min && max.is_none_or(|max| n <= max)
                }
                _ => false,
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(lines: &[(&str, &str)]) -> Vec<(Bytes, Bytes)> {
        lines
            .iter()
            .map(|(n, v)| {
                (
                    Bytes::copy_from_slice(n.as_bytes()),
                    Bytes::copy_from_slice(v.as_bytes()),
                )
            })
            .collect()
    }

    const CLASSES: [u64; 3] = [0, 1024, 1_048_576];

    fn form(lines: &[(&str, &str)]) -> FormSpec {
        FormSpec::of(&Bytes::from_static(b"HTTP/1.1"), &headers(lines), &CLASSES)
    }

    fn holds(f: &FormSpec, lines: &[(&str, &str)]) -> bool {
        f.holds(b"HTTP/1.1", &RequestShape::of(&headers(lines)))
    }

    #[test]
    fn what_a_server_answers_by_tells_forms_apart() {
        let base = form(&[("Host", "www.example.test")]);
        assert_eq!(base.host, HostForm::Name);
        // Other headers, other names, a port: the same form.
        assert!(holds(
            &base,
            &[("Host", "other.test:8080"), ("Accept", "x")]
        ));
        for differing in [
            vec![],
            vec![("Host", "")],
            vec![("Host", "10.0.0.1")],
            vec![("Host", "[::1]:80")],
            vec![("Host", "a b")],
            vec![("Host", "a.test"), ("Host", "a.test")],
            vec![("Host", "a.test"), ("Connection", "close")],
            vec![("Host", "a.test"), ("Expect", "100-continue")],
            vec![("Host", "a.test"), ("Content-Length", "0")],
            vec![("Host", "a.test"), ("Transfer-Encoding", "chunked")],
        ] {
            assert!(!holds(&base, &differing), "{differing:?}");
        }
        assert!(!base.holds(
            b"HTTP/1.0",
            &RequestShape::of(&headers(&[("Host", "a.test")]))
        ));
        // Only what is asked of the connection is part of the form: order, case, repetition
        // and other options do not matter.
        let kept = form(&[("Host", "a.test"), ("Connection", "TE, Keep-Alive")]);
        assert_eq!(kept.connection.as_deref(), Some("keep-alive"));
        for same in [
            &[("Host", "a.test"), ("connection", "keep-alive")][..],
            &[
                ("Host", "a.test"),
                ("Connection", "keep-alive"),
                ("Connection", "te"),
            ],
        ] {
            assert!(holds(&kept, same), "{same:?}");
        }
        assert!(!holds(&kept, &[("Host", "a.test")]));
        assert!(!holds(
            &kept,
            &[("Host", "a.test"), ("Connection", "keep-alive, close")]
        ));
        let plain = form(&[("Host", "a.test")]);
        assert!(holds(
            &plain,
            &[("Host", "a.test"), ("Connection", "upgrade")]
        ));
    }

    #[test]
    fn body_sizes_are_told_apart_by_class() {
        for (n, min, max) in [
            ("0", 0, Some(0)),
            ("1", 1, Some(1024)),
            ("1024", 1, Some(1024)),
            ("1025", 1025, Some(1_048_576)),
            ("4294967296", 1_048_577, None),
        ] {
            let f = form(&[("Content-Length", n)]);
            assert_eq!(f.body, BodyForm::Length { min, max }, "{n}");
            assert!(holds(&f, &[("Content-Length", n)]), "{n}");
        }
        let small = form(&[("Content-Length", "17")]);
        assert!(!holds(&small, &[("Content-Length", "2000")]));
        for unreadable in [
            vec![("Content-Length", "1x")],
            vec![("Content-Length", "-1")],
            vec![("Content-Length", "99999999999999999999999")],
            vec![("Content-Length", "1"), ("Content-Length", "2")],
            vec![("Content-Length", "1"), ("Transfer-Encoding", "chunked")],
            vec![("Transfer-Encoding", "gzip")],
        ] {
            assert_eq!(form(&unreadable).body, BodyForm::Other, "{unreadable:?}");
        }
    }

    #[test]
    fn a_long_value_is_of_no_captured_form() {
        let long = "a,".repeat(200);
        let f = form(&[("Connection", "close")]);
        assert!(!holds(&f, &[("Connection", &long)]));
    }

    #[test]
    fn any_headers_make_a_form_that_holds_for_itself() {
        use proptest::prelude::*;
        let name = prop_oneof![
            Just("host"),
            Just("connection"),
            Just("expect"),
            Just("content-length"),
            Just("transfer-encoding"),
        ];
        let lines =
            proptest::collection::vec((name, proptest::collection::vec(any::<u8>(), 0..40)), 0..6);
        proptest!(|(lines in lines, classes in proptest::collection::btree_set(any::<u64>(), 0..5))| {
            let headers: Vec<(Bytes, Bytes)> = lines
                .into_iter()
                .map(|(n, v)| (Bytes::from_static(n.as_bytes()), Bytes::from(v)))
                .collect();
            let classes: Vec<u64> = classes.into_iter().collect();
            let version = Bytes::from_static(b"HTTP/1.1");
            let f = FormSpec::of(&version, &headers, &classes);
            prop_assert!(f.holds(&version, &RequestShape::of(&headers)));
        });
    }
}
