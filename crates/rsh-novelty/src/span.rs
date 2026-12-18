//! Evidence locations: byte spans into the raw request and the field they belong to.

use serde::{Deserialize, Serialize};

/// A half-open byte range `[start, end)` into an observation's raw bytes.
///
/// Every span this crate emits satisfies `start <= end <= raw.len()`.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
pub struct Span {
    /// First byte (inclusive).
    pub start: usize,
    /// End (exclusive).
    pub end: usize,
}

impl Span {
    /// A span; the bounds are swapped if given in the wrong order.
    pub fn new(start: usize, end: usize) -> Self {
        if start <= end {
            Self { start, end }
        } else {
            Self {
                start: end,
                end: start,
            }
        }
    }

    /// Number of bytes covered.
    pub fn len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }

    /// True when the span covers no byte.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The covered bytes, or an empty slice when the span is out of range.
    pub fn slice<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        raw.get(self.start..self.end).unwrap_or(&[])
    }

    /// True when the span lies within a buffer of `len` bytes.
    pub fn within(&self, len: usize) -> bool {
        self.start <= self.end && self.end <= len
    }

    /// The span clipped to a buffer of `len` bytes.
    pub fn clamp(self, len: usize) -> Self {
        Self::new(self.start.min(len), self.end.min(len))
    }

    /// Smallest span covering both.
    pub fn cover(self, other: Span) -> Self {
        Self::new(self.start.min(other.start), self.end.max(other.end))
    }

    /// The span shifted by `offset` bytes.
    pub fn offset(self, offset: usize) -> Self {
        Self::new(
            self.start.saturating_add(offset),
            self.end.saturating_add(offset),
        )
    }
}

/// Which part of a request a span belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum Field {
    /// The whole HTTP request line.
    RequestLine,
    /// The request method.
    Method,
    /// The request target as sent.
    Target,
    /// The path component of the target.
    Path,
    /// A query parameter name (the name is attacker-controlled, capped and lossily decoded).
    QueryKey(String),
    /// A query parameter value, named by its key.
    QueryValue(String),
    /// A header name.
    HeaderName(String),
    /// A header value (header name).
    HeaderValue(String),
    /// The header block as a whole.
    Headers,
    /// The name of a form-encoded body parameter.
    BodyKey(String),
    /// The value of a form-encoded body parameter, named by its key.
    BodyParam(String),
    /// The whole body.
    Body,
    /// The raw bytes of a non-HTTP protocol unit, or the request as a whole.
    Raw,
}

impl Field {
    /// Short human label, used in explanations.
    pub fn label(&self) -> String {
        match self {
            Field::RequestLine => "request line".to_owned(),
            Field::Method => "method".to_owned(),
            Field::Target => "target".to_owned(),
            Field::Path => "path".to_owned(),
            Field::QueryKey(k) => format!("query key {k:?}"),
            Field::QueryValue(k) => format!("query parameter {k:?}"),
            Field::HeaderName(h) => format!("header name {h:?}"),
            Field::HeaderValue(h) => format!("header {h:?}"),
            Field::Headers => "headers".to_owned(),
            Field::BodyKey(k) => format!("body key {k:?}"),
            Field::BodyParam(k) => format!("body parameter {k:?}"),
            Field::Body => "body".to_owned(),
            Field::Raw => "raw bytes".to_owned(),
        }
    }
}

/// One piece of evidence: where, in which field, and what was seen there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Byte range in the raw request (always within bounds).
    pub span: Span,
    /// Which field it is in.
    pub field: Field,
    /// What the extractor recognised, for example `double-encoded traversal`.
    pub label: String,
    /// A short, escaped excerpt of the raw bytes under `span`.
    pub excerpt: String,
}

impl Evidence {
    /// Builds evidence, clamping the span to the raw buffer and taking an excerpt.
    pub fn new(raw: &[u8], span: Span, field: Field, label: impl Into<String>) -> Self {
        let span = span.clamp(raw.len());
        Self {
            span,
            field,
            label: label.into(),
            excerpt: excerpt(raw, span, EXCERPT_MAX),
        }
    }
}

/// Maximum number of characters in an evidence excerpt.
pub const EXCERPT_MAX: usize = 64;

/// An escaped, printable excerpt of `raw[span]`, at most `max` source bytes, with `…` when cut.
pub fn excerpt(raw: &[u8], span: Span, max: usize) -> String {
    let bytes = span.slice(raw);
    let take = bytes.len().min(max);
    let mut out = String::with_capacity(take.saturating_add(4));
    for &b in bytes.iter().take(take) {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\r' => out.push_str("\\r"),
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(char::from(b)),
            _ => {
                out.push_str("\\x");
                out.push(hex_digit(b >> 4));
                out.push(hex_digit(b & 0x0f));
            }
        }
    }
    if bytes.len() > take {
        out.push('…');
    }
    out
}

fn hex_digit(n: u8) -> char {
    char::from(
        b"0123456789abcdef"
            .get(usize::from(n & 0x0f))
            .copied()
            .unwrap_or(b'0'),
    )
}

/// Lossy, capped string of attacker-controlled bytes, for use as a name.
pub fn lossy_name(bytes: &[u8], max: usize) -> String {
    let cut = bytes.get(..bytes.len().min(max)).unwrap_or(&[]);
    String::from_utf8_lossy(cut).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excerpt_escapes_and_cuts() {
        let raw = b"ab\x00\r\n\\cd";
        assert_eq!(
            excerpt(raw, Span::new(0, raw.len()), 64),
            "ab\\x00\\r\\n\\\\cd"
        );
        assert_eq!(excerpt(raw, Span::new(0, raw.len()), 2), "ab…");
        assert_eq!(excerpt(raw, Span::new(5, 100), 64), "");
    }

    #[test]
    fn span_helpers() {
        let s = Span::new(9, 3);
        assert_eq!(s, Span { start: 3, end: 9 });
        assert_eq!(s.len(), 6);
        assert!(s.within(9));
        assert!(!s.within(8));
        assert_eq!(s.clamp(5), Span::new(3, 5));
        assert_eq!(s.slice(b"0123"), b"");
        assert_eq!(Span::new(1, 2).cover(Span::new(5, 7)), Span::new(1, 7));
    }
}
