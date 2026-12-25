//! Request head: incremental end-of-head scanner and tolerant, lossless parser.
//!
//! The scanner only finds where the head ends (or which limit it broke). The parser turns the
//! exact head bytes into views — request line tokens, an ordered header list with original
//! casing — and an ordered anomaly list. Every view is a slice of [`RequestHead::raw`], except
//! the value of a folded header, which joins its lines with one SP as RFC 9112 §5.2 says a
//! recipient may.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::anomaly::{Anomaly, AnomalySink};
use crate::policy::{Limits, LineCutoff, VersionSyntax};
use crate::raw::RawBytes;

/// The version token split into its parts, exactly as received. Every part is a slice of the
/// token; nothing is normalised, so `HTTP/1.01`, `http/1.1` and `HTTP/1.1` stay distinct.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionToken {
    /// The bytes before the first `/` (the protocol name), the whole token without one.
    pub name: RawBytes,
    /// Whether the token has a `/`.
    pub has_slash: bool,
    /// The bytes between the `/` and the first `.` after it.
    pub major: RawBytes,
    /// Whether a `.` follows the `/`.
    pub has_dot: bool,
    /// The bytes after that `.`.
    pub minor: RawBytes,
    /// `major` as a decimal number, when it is 1 to 9 ASCII digits.
    pub major_value: Option<u32>,
    /// `minor` as a decimal number, when it is 1 to 9 ASCII digits.
    pub minor_value: Option<u32>,
    /// The token is exactly `HTTP/` DIGIT `.` DIGIT.
    pub canonical: bool,
    /// Whitespace between the token and the line terminator (empty when none). After a
    /// version its major number decides, everything up to the terminator.
    pub trailing: RawBytes,
}

impl VersionToken {
    /// Splits a version token. `trailing` is the whitespace after it on the line.
    pub fn split(token: &RawBytes, trailing: RawBytes) -> Self {
        let t = token.as_slice();
        let bytes = token.bytes();
        let slash = t.iter().position(|&b| b == b'/');
        let (name, rest_start) = match slash {
            Some(s) => (bytes.slice(..s), Some(s.saturating_add(1))),
            None => (bytes.clone(), None),
        };
        let mut out = Self {
            name: RawBytes(name),
            has_slash: slash.is_some(),
            trailing,
            ..Self::default()
        };
        if let Some(rs) = rest_start {
            let rest = t.get(rs..).unwrap_or_default();
            match rest.iter().position(|&b| b == b'.') {
                Some(d) => {
                    let dot = rs.saturating_add(d);
                    out.major = RawBytes(bytes.slice(rs.min(t.len())..dot.min(t.len())));
                    out.has_dot = true;
                    out.minor = RawBytes(bytes.slice(dot.saturating_add(1).min(t.len())..));
                }
                None => out.major = RawBytes(bytes.slice(rs.min(t.len())..)),
            }
        }
        out.major_value = decimal(&out.major);
        out.minor_value = decimal(&out.minor);
        out.canonical = parse_version(t).is_some();
        out
    }

    /// The version this token stands for under `syntax`, if it parses.
    pub fn version_under(&self, syntax: &VersionSyntax) -> Option<HttpVersion> {
        let name_ok = if syntax.case_insensitive_name {
            self.name.eq_ignore_ascii_case(b"HTTP")
        } else {
            self.name == "HTTP"
        };
        if !name_ok || !self.has_slash {
            return None;
        }
        if let Some(above) = syntax.major_decides_above
            && let Some(major) = deciding_major(self.major.as_slice(), above)
        {
            return Some(HttpVersion { major, minor: 0 });
        }
        if !self.has_dot {
            return None;
        }
        let zeros_refused =
            |d: &[u8], allowed: bool| d.len() > 1 && d.first() == Some(&b'0') && !allowed;
        let number = |digits: &RawBytes, value: Option<u32>, zeros: bool| -> Option<u8> {
            let d = digits.as_slice();
            if d.is_empty() || d.len() > usize::from(syntax.max_digits.max(1)) {
                return None;
            }
            if zeros_refused(d, zeros) {
                return None;
            }
            u8::try_from(value?).ok()
        };
        let minor_zeros = syntax.minor_leading_zeros.unwrap_or(syntax.leading_zeros);
        let minor = match syntax.minor_max {
            None => number(&self.minor, self.minor_value, minor_zeros)?,
            // Any number of digits, bounded by value.
            Some(max) => {
                let d = self.minor.as_slice();
                if d.is_empty()
                    || !d.iter().all(u8::is_ascii_digit)
                    || zeros_refused(d, minor_zeros)
                {
                    return None;
                }
                let value = d.iter().fold(0u64, |acc, &b| {
                    acc.saturating_mul(10)
                        .saturating_add(u64::from(b.saturating_sub(b'0')))
                });
                if value > u64::from(max) {
                    return None;
                }
                u8::try_from(value).unwrap_or(u8::MAX)
            }
        };
        Some(HttpVersion {
            major: number(&self.major, self.major_value, syntax.leading_zeros)?,
            minor,
        })
    }
}

/// The leading digits of `major`, when they start with `1` to `9` and name a number above
/// `above`, whatever follows them; numbers above 255 read as 255.
fn deciding_major(major: &[u8], above: u8) -> Option<u8> {
    if !matches!(major.first(), Some(b'1'..=b'9')) {
        return None;
    }
    let value = major
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .fold(0u8, |acc, &b| {
            acc.saturating_mul(10)
                .saturating_add(b.saturating_sub(b'0'))
        });
    (value > above).then_some(value)
}

/// Looks for the byte that decides a request's version by its major number alone: the digit
/// of the third token of the request line (`HTTP/` digits) that takes the major number above
/// `major_decides_above`. Each call looks only at bytes it has not seen.
#[derive(Clone, Debug, Default)]
pub(crate) struct VersionWatch {
    pos: usize,
    /// Tokens completed before the current one.
    token: u8,
    in_token: bool,
    /// Bytes of the third token seen.
    taken: usize,
    major: u32,
    done: bool,
}

impl VersionWatch {
    /// `buf`: the bytes of this request received so far (it only grows between calls). The
    /// offset of the deciding byte, once it is there.
    pub(crate) fn step(&mut self, buf: &[u8], syntax: &VersionSyntax) -> Option<usize> {
        let above = u32::from(syntax.major_decides_above?);
        while !self.done {
            let &b = buf.get(self.pos)?;
            let at = self.pos;
            self.pos = self.pos.saturating_add(1);
            let empty_line = self.token == 0 && !self.in_token && matches!(b, b'\r' | b'\n');
            if empty_line {
                continue;
            }
            if b == b'\n' {
                self.done = true;
                continue;
            }
            if is_ws(b) {
                if self.in_token {
                    self.in_token = false;
                    self.token = self.token.saturating_add(1);
                    // The third token ended without deciding.
                    self.done = self.token > 2;
                }
                continue;
            }
            self.in_token = true;
            if self.token < 2 {
                continue;
            }
            let k = self.taken;
            self.taken = self.taken.saturating_add(1);
            match k {
                0..=3 => {
                    let want = b"HTTP".get(k).copied().unwrap_or_default();
                    let same = if syntax.case_insensitive_name {
                        want.eq_ignore_ascii_case(&b)
                    } else {
                        want == b
                    };
                    self.done = !same;
                }
                4 => self.done = b != b'/',
                _ => {
                    // A major number does not start with 0.
                    if !b.is_ascii_digit() || (k == 5 && b == b'0') {
                        self.done = true;
                        continue;
                    }
                    self.major = self
                        .major
                        .saturating_mul(10)
                        .saturating_add(u32::from(b.saturating_sub(b'0')));
                    if self.major > above {
                        self.done = true;
                        return Some(at);
                    }
                }
            }
        }
        None
    }
}

/// 1 to 9 ASCII digits as a number.
fn decimal(d: &[u8]) -> Option<u32> {
    if d.is_empty() || d.len() > 9 || !d.iter().all(u8::is_ascii_digit) {
        return None;
    }
    d.iter().try_fold(0u32, |acc, &b| {
        acc.checked_mul(10)?
            .checked_add(u32::from(b.saturating_sub(b'0')))
    })
}

/// `HTTP/` major `.` minor, from a well-formed version token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HttpVersion {
    pub major: u8,
    pub minor: u8,
}

impl HttpVersion {
    /// HTTP/1.0.
    pub const HTTP_10: Self = Self { major: 1, minor: 0 };
    /// HTTP/1.1.
    pub const HTTP_11: Self = Self { major: 1, minor: 1 };
}

/// The form of the request target (RFC 9112 §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetForm {
    /// `/path?query`.
    Origin,
    /// `scheme://authority/path`.
    Absolute,
    /// `host:port`.
    Authority,
    /// `*`.
    Asterisk,
    /// None of the above (or empty).
    Other,
}

/// One header field as received.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderField {
    /// Exact bytes: the field line and its continuation lines, terminators included.
    pub raw: RawBytes,
    /// Field name with original casing; whitespace before the colon removed.
    pub name: RawBytes,
    /// Field value without surrounding whitespace; continuation lines joined with one SP.
    pub value: RawBytes,
    /// Whether the line had a colon. Without one, `name` is the whole line.
    pub has_colon: bool,
    /// Whether continuation lines were folded into this field.
    pub folded: bool,
}

impl HeaderField {
    /// Case-insensitive comparison of the field name.
    pub fn is(&self, name: &str) -> bool {
        self.has_colon && self.name.eq_ignore_ascii_case(name.as_bytes())
    }
}

/// A request head: exact bytes plus parsed views.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestHead {
    /// Every byte of the head, from the first leading empty line to the terminating empty line.
    pub raw: RawBytes,
    /// Empty lines received before the request line.
    pub leading: RawBytes,
    /// The request line with its terminator.
    pub request_line: RawBytes,
    /// First token of the request line.
    pub method: RawBytes,
    /// The bytes between the method and the version token (between the first and last
    /// whitespace runs when there are more than three tokens).
    pub target: RawBytes,
    /// The last token when the request line has at least three, exactly as received.
    pub version: Option<RawBytes>,
    /// `version` when it parses under the policy's `parse.version` syntax (by default
    /// `HTTP/` DIGIT `.` DIGIT, case-sensitive).
    pub parsed_version: Option<HttpVersion>,
    /// `version` split into its parts, raw (present whenever `version` is).
    #[serde(default)]
    pub version_token: Option<VersionToken>,
    /// Form of `target`.
    pub target_form: TargetForm,
    /// Header fields in received order.
    pub headers: Vec<HeaderField>,
    /// The empty line that ended the head; empty when the head ended otherwise.
    pub terminator: RawBytes,
    /// Whether the head ended with an empty line or as an HTTP/0.9 simple request.
    pub complete: bool,
    /// Whether the head is an HTTP/0.9 simple request (ended after the request line).
    pub http09: bool,
}

impl RequestHead {
    /// The first field named `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&HeaderField> {
        self.headers.iter().find(|h| h.is(name))
    }

    /// All fields named `name` (case-insensitive), in order.
    pub fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a HeaderField> {
        self.headers.iter().filter(move |h| h.is(name))
    }
}

// ---------------------------------------------------------------------------------------------
// Scanner
// ---------------------------------------------------------------------------------------------

/// Result of scanning the bytes received so far.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Scan {
    /// No end of head yet, no limit broken.
    NeedMore,
    /// The head is `buf[..end]`.
    Complete { end: usize, http09: bool },
    /// A limit was broken; the anomaly says which.
    Limit(Anomaly),
}

/// Finds the end of a request head incrementally: each call scans only new bytes.
#[derive(Clone, Debug, Default)]
pub(crate) struct HeadScanner {
    pos: usize,
    line_start: usize,
    seen_request_line: bool,
    header_lines: usize,
    /// Where the header lines start, once the request line has ended.
    headers_from: Option<usize>,
    /// Bytes after which a broken limit is noticed, however they arrive.
    limit_at: usize,
}

impl HeadScanner {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Whether the request line has been fully received.
    pub(crate) fn request_line_done(&self) -> bool {
        self.seen_request_line
    }

    /// Where the header lines start, once the request line has ended.
    pub(crate) fn headers_from(&self) -> Option<usize> {
        self.headers_from
    }

    /// After [`Scan::Limit`]: the length of the shortest input that breaks the limit.
    pub(crate) fn limit_at(&self) -> usize {
        self.limit_at
    }

    /// Notes where a line's limit is first noticed: at the end of `buf`, which ends with the
    /// line, at the latest.
    fn line_limit(&mut self, limit: usize, buf: &[u8], limits: &Limits) {
        let mut bytes = match limits.line_cutoff {
            LineCutoff::LineEnd => usize::MAX,
            LineCutoff::Certain if limits.count_terminator => limit,
            LineCutoff::Exceeded | LineCutoff::Certain => limit.saturating_add(1),
        };
        // A CR there may be the start of the terminator: the byte after it tells.
        let over = self.line_start.saturating_add(limit);
        if !limits.count_terminator && buf.get(over) == Some(&b'\r') {
            bytes = bytes.saturating_add(1);
        }
        self.limit_at = self.line_start.saturating_add(bytes).min(buf.len());
    }

    /// Scans `buf` (the bytes of this request received so far; it only ever grows between
    /// calls).
    pub(crate) fn scan(&mut self, buf: &[u8], limits: &Limits, http09: bool) -> Scan {
        let scan = self.lines(buf, limits, http09);
        // A head already too large when the limit is noticed is reported as that, as it is
        // when the bytes arrive one at a time.
        let largest = limits.max_head.saturating_add(1);
        if matches!(scan, Scan::Limit(_)) && self.limit_at > largest {
            self.limit_at = largest;
            return Scan::Limit(Anomaly::HeadTooLarge {
                limit: limits.max_head,
            });
        }
        scan
    }

    fn lines(&mut self, buf: &[u8], limits: &Limits, http09: bool) -> Scan {
        while let Some(rel) = buf
            .get(self.pos..)
            .and_then(|s| s.iter().position(|&b| b == b'\n'))
        {
            let nl = self.pos.saturating_add(rel);
            let end = nl.saturating_add(1);
            let line = buf.get(self.line_start..end).unwrap_or_default();
            let content = strip_terminator(line);
            let measured = if limits.count_terminator {
                line.len()
            } else {
                content.len()
            };
            self.pos = end;
            if !self.seen_request_line {
                if content.is_empty() {
                    self.line_start = end;
                    continue;
                }
                self.seen_request_line = true;
                self.headers_from = Some(end);
                if measured > limits.max_request_line {
                    self.line_limit(
                        limits.max_request_line,
                        buf.get(..end).unwrap_or(buf),
                        limits,
                    );
                    return Scan::Limit(Anomaly::RequestLineTooLong {
                        limit: limits.max_request_line,
                    });
                }
                if http09 && token_count(content) == 2 {
                    return self.finish(end, true, limits);
                }
            } else {
                if content.is_empty() {
                    return self.finish(end, false, limits);
                }
                if measured > limits.max_header_line {
                    self.line_limit(
                        limits.max_header_line,
                        buf.get(..end).unwrap_or(buf),
                        limits,
                    );
                    return Scan::Limit(Anomaly::HeaderLineTooLong {
                        line: self.header_lines,
                        limit: limits.max_header_line,
                    });
                }
                self.header_lines = self.header_lines.saturating_add(1);
                if self.header_lines > limits.max_headers {
                    self.limit_at = end;
                    return Scan::Limit(Anomaly::TooManyHeaders {
                        limit: limits.max_headers,
                    });
                }
            }
            self.line_start = end;
        }
        self.pos = buf.len();
        let partial = buf.get(self.line_start..).unwrap_or_default();
        if !self.seen_request_line {
            if partial_exceeds(partial, limits.max_request_line, limits) {
                self.line_limit(limits.max_request_line, buf, limits);
                return Scan::Limit(Anomaly::RequestLineTooLong {
                    limit: limits.max_request_line,
                });
            }
        } else if partial_exceeds(partial, limits.max_header_line, limits) {
            self.line_limit(limits.max_header_line, buf, limits);
            return Scan::Limit(Anomaly::HeaderLineTooLong {
                line: self.header_lines,
                limit: limits.max_header_line,
            });
        }
        if buf.len() > limits.max_head {
            self.limit_at = limits.max_head.saturating_add(1);
            return Scan::Limit(Anomaly::HeadTooLarge {
                limit: limits.max_head,
            });
        }
        Scan::NeedMore
    }

    fn finish(&mut self, end: usize, http09: bool, limits: &Limits) -> Scan {
        if end > limits.max_head {
            self.limit_at = limits.max_head.saturating_add(1);
            Scan::Limit(Anomaly::HeadTooLarge {
                limit: limits.max_head,
            })
        } else {
            Scan::Complete { end, http09 }
        }
    }
}

/// Whether a line still arriving (`partial`, no LF yet) is cut off by `limit`.
fn partial_exceeds(partial: &[u8], limit: usize, limits: &Limits) -> bool {
    match limits.line_cutoff {
        LineCutoff::LineEnd => false,
        LineCutoff::Exceeded => {
            if limits.count_terminator {
                partial.len() > limit
            } else {
                // A final CR may be the start of the terminator.
                partial.strip_suffix(b"\r").unwrap_or(partial).len() > limit
            }
        }
        LineCutoff::Certain => {
            if limits.count_terminator {
                // The LF still has to come, so the line will be at least one byte longer.
                partial.len() >= limit
            } else {
                partial.strip_suffix(b"\r").unwrap_or(partial).len() > limit
            }
        }
    }
}

/// Number of SP/HTAB-separated tokens in a line.
fn token_count(content: &[u8]) -> usize {
    content
        .split(|&b| is_ws(b))
        .filter(|t| !t.is_empty())
        .count()
}

/// Content of a line without its LF and the CR before it.
fn strip_terminator(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

// ---------------------------------------------------------------------------------------------
// Character classes
// ---------------------------------------------------------------------------------------------

/// `tchar` from RFC 9110 §5.6.2.
pub(crate) fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

pub(crate) fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

pub(crate) fn trim_ows(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&b| !is_ws(b)).unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|&b| !is_ws(b))
        .map_or(start, |p| p.saturating_add(1));
    s.get(start..end).unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Term {
    CrLf,
    Lf,
    None,
}

#[derive(Clone, Copy, Debug)]
struct Line {
    start: usize,
    content_end: usize,
    end: usize,
    term: Term,
}

impl Line {
    fn is_empty_line(&self) -> bool {
        self.content_end == self.start && self.term != Term::None
    }
}

fn split_lines(raw: &[u8]) -> Vec<Line> {
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < raw.len() {
        let rest = raw.get(start..).unwrap_or_default();
        match rest.iter().position(|&b| b == b'\n') {
            Some(rel) => {
                let nl = start.saturating_add(rel);
                let cr = nl > start && raw.get(nl.saturating_sub(1)) == Some(&b'\r');
                out.push(Line {
                    start,
                    content_end: if cr { nl.saturating_sub(1) } else { nl },
                    end: nl.saturating_add(1),
                    term: if cr { Term::CrLf } else { Term::Lf },
                });
                start = nl.saturating_add(1);
            }
            None => {
                out.push(Line {
                    start,
                    content_end: raw.len(),
                    end: raw.len(),
                    term: Term::None,
                });
                break;
            }
        }
    }
    out
}

/// Parses head bytes. `raw` is the exact head (or, for an incomplete head, every byte
/// received). `http09` says the scanner ended the head after a two-token request line.
#[cfg(test)]
pub(crate) fn parse_head(raw: Bytes, http09: bool, sink: &mut AnomalySink) -> RequestHead {
    parse_head_with(raw, http09, &VersionSyntax::default(), sink)
}

/// [`parse_head`] with the policy's version syntax.
pub(crate) fn parse_head_with(
    raw: Bytes,
    http09: bool,
    syntax: &VersionSyntax,
    sink: &mut AnomalySink,
) -> RequestHead {
    let lines = split_lines(&raw);
    let slice = |a: usize, b: usize| RawBytes(raw.slice(a.min(raw.len())..b.min(raw.len())));

    // Line-level anomalies, in byte order.
    for l in &lines {
        let content = raw.get(l.start..l.content_end).unwrap_or_default();
        for (i, &b) in content.iter().enumerate() {
            if b == b'\r' {
                sink.push(Anomaly::BareCr {
                    offset: l.start.saturating_add(i),
                });
            }
        }
        if l.term == Term::Lf {
            sink.push(Anomaly::BareLf {
                offset: l.end.saturating_sub(1),
            });
        }
    }

    let leading_count = lines.iter().take_while(|l| l.is_empty_line()).count();
    if leading_count > 0 {
        sink.push(Anomaly::LeadingEmptyLines {
            count: leading_count,
        });
    }
    let leading_end = lines
        .get(leading_count)
        .map_or(raw.len(), |l| l.start)
        .min(raw.len());

    let mut head = RequestHead {
        raw: RawBytes(raw.clone()),
        leading: slice(0, leading_end),
        request_line: RawBytes::new(),
        method: RawBytes::new(),
        target: RawBytes::new(),
        version: None,
        parsed_version: None,
        version_token: None,
        target_form: TargetForm::Other,
        headers: Vec::new(),
        terminator: RawBytes::new(),
        complete: false,
        http09: false,
    };

    let Some(rl) = lines.get(leading_count) else {
        return head;
    };
    head.request_line = slice(rl.start, rl.end);
    parse_request_line(&raw, rl, &mut head, syntax, sink);

    if http09 && rl.term != Term::None {
        head.complete = true;
        head.http09 = true;
        sink.push(Anomaly::Http09SimpleRequest);
        check_host(&head, sink);
        return head;
    }

    let mut idx = leading_count.saturating_add(1);
    while let Some(l) = lines.get(idx) {
        idx = idx.saturating_add(1);
        if l.is_empty_line() {
            head.terminator = slice(l.start, l.end);
            head.complete = true;
            break;
        }
        parse_header_line(&raw, l, &mut head.headers, sink);
    }
    check_host(&head, sink);
    head
}

fn check_host(head: &RequestHead, sink: &mut AnomalySink) {
    let hosts = head.headers.iter().filter(|h| h.is("host")).count();
    if hosts > 1 {
        sink.push(Anomaly::DuplicateHost { count: hosts });
    } else if hosts == 0
        && head
            .parsed_version
            .is_some_and(|v| v >= HttpVersion::HTTP_11)
    {
        sink.push(Anomaly::MissingHost);
    }
}

/// A `(start, end)` byte range.
type Span = (usize, usize);

fn parse_request_line(
    raw: &Bytes,
    rl: &Line,
    head: &mut RequestHead,
    syntax: &VersionSyntax,
    sink: &mut AnomalySink,
) {
    let content = raw.get(rl.start..rl.content_end).unwrap_or_default();
    let base = rl.start;
    let at = |i: usize| base.saturating_add(i);

    // Tokens and whitespace runs, as (start, end) relative to `content`.
    let mut tokens: Vec<Span> = Vec::new();
    let mut runs: Vec<Span> = Vec::new();
    let mut i = 0usize;
    while i < content.len() {
        let ws = content.get(i).is_some_and(|&b| is_ws(b));
        let len = content
            .get(i..)
            .unwrap_or_default()
            .iter()
            .take_while(|&&b| is_ws(b) == ws)
            .count()
            .max(1);
        let j = i.saturating_add(len).min(content.len());
        if ws {
            runs.push((i, j));
        } else {
            tokens.push((i, j));
        }
        i = j;
    }

    // Method: everything before the first whitespace.
    let method_end = content
        .iter()
        .position(|&b| is_ws(b))
        .unwrap_or(content.len());
    let method = content.get(..method_end).unwrap_or_default();
    head.method = RawBytes(raw.slice(at(0)..at(method_end)));
    if method.is_empty() {
        sink.push(Anomaly::EmptyMethod);
    }
    for (k, &b) in method.iter().enumerate() {
        if !is_tchar(b) && b != b'\r' {
            sink.push(Anomaly::InvalidMethodByte {
                offset: at(k),
                byte: b,
            });
        }
    }

    for &(s, e) in &runs {
        let run = content.get(s..e).unwrap_or_default();
        if run != b" " || s == 0 || e == content.len() {
            sink.push(Anomaly::RequestLineWhitespace { offset: at(s) });
        }
    }

    // Tokens after the method.
    let rest: Vec<Span> = tokens
        .iter()
        .copied()
        .filter(|&(s, _)| s >= method_end)
        .collect();
    // Whatever follows a version that its major number decides is not part of the line's
    // meaning: `GET / HTTP/3 junk` asks for `/` in HTTP/3.
    let decided = |span: &Span| {
        let token = RawBytes(raw.slice(at(span.0)..at(span.1)));
        let t = VersionToken::split(&token, RawBytes::new());
        syntax.major_decides_above.is_some_and(|above| {
            deciding_major(t.major.as_slice(), above).is_some() && t.version_under(syntax).is_some()
        })
    };
    let (target, version): (Option<Span>, Option<Span>) = match rest.as_slice() {
        [] => (None, None),
        [t] => (Some(*t), None),
        [t, v, ..] if rest.len() == 2 || decided(v) => (Some(*t), Some(*v)),
        [first, .., last] => {
            let mid_end = rest
                .get(rest.len().saturating_sub(2))
                .map_or(first.1, |p| p.1);
            if let Some(&(_, e)) = rest.first() {
                sink.push(Anomaly::WhitespaceInTarget { offset: at(e) });
            }
            (Some((first.0, mid_end)), Some(*last))
        }
    };

    match target {
        None => sink.push(Anomaly::MissingTarget),
        Some((s, e)) => {
            head.target = RawBytes(raw.slice(at(s)..at(e)));
            let t = content.get(s..e).unwrap_or_default();
            for (k, &b) in t.iter().enumerate() {
                if (b < 0x20 && b != b'\t') || b >= 0x7f {
                    sink.push(Anomaly::InvalidTargetByte {
                        offset: at(s.saturating_add(k)),
                        byte: b,
                    });
                }
            }
        }
    }

    let is_connect = method == b"CONNECT";
    head.target_form = classify_target(&head.target);
    match head.target_form {
        TargetForm::Origin => {}
        TargetForm::Absolute => sink.push(Anomaly::AbsoluteFormTarget),
        TargetForm::Authority => sink.push(Anomaly::AuthorityFormTarget {
            method_is_connect: is_connect,
        }),
        TargetForm::Asterisk => sink.push(Anomaly::AsteriskFormTarget {
            method_is_options: method == b"OPTIONS",
        }),
        TargetForm::Other => {
            if target.is_some() {
                sink.push(Anomaly::UnrecognisedTargetForm);
            }
        }
    }
    if is_connect && head.target_form != TargetForm::Authority {
        sink.push(Anomaly::ConnectWithoutAuthority);
    }

    match version {
        None => {
            if target.is_some() {
                sink.push(Anomaly::MissingVersion);
            }
        }
        Some((s, e)) => {
            let v = RawBytes(raw.slice(at(s)..at(e)));
            let trailing = RawBytes(raw.slice(at(e)..at(content.len())));
            let token = VersionToken::split(&v, trailing);
            let parsed = token.version_under(syntax);
            if parsed.is_some() && !token.canonical {
                sink.push(Anomaly::NonCanonicalVersion { raw: v.clone() });
            }
            head.version_token = Some(token);
            match parsed {
                Some(pv) => {
                    head.parsed_version = Some(pv);
                    if pv != HttpVersion::HTTP_10 && pv != HttpVersion::HTTP_11 {
                        sink.push(Anomaly::UnusualVersion {
                            major: pv.major,
                            minor: pv.minor,
                        });
                    }
                    if method == b"PRI" && head.target == "*" && pv.major == 2 {
                        sink.push(Anomaly::Http2Preface);
                    }
                }
                None => sink.push(Anomaly::BadVersion { raw: v.clone() }),
            }
            head.version = Some(v);
        }
    }
}

/// `HTTP/` DIGIT `.` DIGIT, case-sensitive.
fn parse_version(v: &[u8]) -> Option<HttpVersion> {
    match v {
        [b'H', b'T', b'T', b'P', b'/', ma, b'.', mi]
            if ma.is_ascii_digit() && mi.is_ascii_digit() =>
        {
            Some(HttpVersion {
                major: ma.saturating_sub(b'0'),
                minor: mi.saturating_sub(b'0'),
            })
        }
        _ => None,
    }
}

fn classify_target(t: &[u8]) -> TargetForm {
    match t {
        [] => TargetForm::Other,
        [b'*'] => TargetForm::Asterisk,
        [b'/', ..] => TargetForm::Origin,
        _ if is_absolute(t) => TargetForm::Absolute,
        _ if is_authority(t) => TargetForm::Authority,
        _ => TargetForm::Other,
    }
}

fn is_absolute(t: &[u8]) -> bool {
    let Some(colon) = t.iter().position(|&b| b == b':') else {
        return false;
    };
    let scheme = t.get(..colon).unwrap_or_default();
    let starts_alpha = scheme.first().is_some_and(|b| b.is_ascii_alphabetic());
    starts_alpha
        && scheme
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        && t.get(colon..).is_some_and(|r| r.starts_with(b"://"))
}

fn is_authority(t: &[u8]) -> bool {
    if t.iter().any(|&b| matches!(b, b'/' | b'?' | b'#' | b'@')) {
        return false;
    }
    let Some(colon) = t.iter().rposition(|&b| b == b':') else {
        return false;
    };
    let host = t.get(..colon).unwrap_or_default();
    let port = t.get(colon.saturating_add(1)..).unwrap_or_default();
    let host_ok = if host.starts_with(b"[") {
        host.ends_with(b"]") && host.len() > 2
    } else {
        !host.is_empty() && !host.contains(&b':')
    };
    host_ok && !port.is_empty() && port.iter().all(u8::is_ascii_digit)
}

fn parse_header_line(
    raw: &Bytes,
    l: &Line,
    headers: &mut Vec<HeaderField>,
    sink: &mut AnomalySink,
) {
    let content = raw.get(l.start..l.content_end).unwrap_or_default();
    let slice = |a: usize, b: usize| RawBytes(raw.slice(a.min(raw.len())..b.min(raw.len())));
    let index = headers.len();

    if content.first().is_some_and(|&b| is_ws(b)) {
        let cont = trim_ows(content);
        if let Some(last) = headers.last_mut() {
            sink.push(Anomaly::ObsFold {
                header: index.saturating_sub(1),
                offset: l.start,
            });
            let mut raw_span =
                Vec::with_capacity(last.raw.len().saturating_add(l.end.saturating_sub(l.start)));
            raw_span.extend_from_slice(&last.raw);
            raw_span.extend_from_slice(raw.get(l.start..l.end).unwrap_or_default());
            last.raw = RawBytes::from(raw_span);
            if !cont.is_empty() {
                let mut v = Vec::with_capacity(
                    last.value
                        .len()
                        .saturating_add(cont.len())
                        .saturating_add(1),
                );
                v.extend_from_slice(&last.value);
                if !v.is_empty() {
                    v.push(b' ');
                }
                v.extend_from_slice(cont);
                last.value = RawBytes::from(v);
            }
            last.folded = true;
        } else {
            sink.push(Anomaly::ContinuationWithoutHeader {
                header: index,
                offset: l.start,
            });
            let vs = l.start.saturating_add(offset_in(content, cont));
            headers.push(HeaderField {
                raw: slice(l.start, l.end),
                name: RawBytes::new(),
                value: slice(vs, vs.saturating_add(cont.len())),
                has_colon: false,
                folded: false,
            });
        }
        return;
    }

    let Some(colon) = content.iter().position(|&b| b == b':') else {
        sink.push(Anomaly::MissingColon { header: index });
        headers.push(HeaderField {
            raw: slice(l.start, l.end),
            name: slice(l.start, l.content_end),
            value: RawBytes::new(),
            has_colon: false,
            folded: false,
        });
        return;
    };

    let name_raw = content.get(..colon).unwrap_or_default();
    let name_len = name_raw
        .iter()
        .rposition(|&b| !is_ws(b))
        .map_or(0, |p| p.saturating_add(1));
    if name_raw.is_empty() {
        sink.push(Anomaly::EmptyHeaderName { header: index });
    }
    if name_len != name_raw.len() {
        sink.push(Anomaly::WhitespaceBeforeColon { header: index });
    }
    for (k, &b) in name_raw.iter().take(name_len).enumerate() {
        if !is_tchar(b) && b != b'\r' {
            sink.push(Anomaly::InvalidHeaderNameByte {
                header: index,
                offset: l.start.saturating_add(k),
                byte: b,
            });
        }
    }
    let after = content.get(colon.saturating_add(1)..).unwrap_or_default();
    let value = trim_ows(after);
    let vs = l
        .start
        .saturating_add(colon)
        .saturating_add(1)
        .saturating_add(offset_in(after, value));
    for (k, &b) in value.iter().enumerate() {
        if ((b < 0x20 && b != b'\t') || b == 0x7f) && b != b'\r' {
            sink.push(Anomaly::InvalidHeaderValueByte {
                header: index,
                offset: vs.saturating_add(k),
                byte: b,
            });
        }
    }
    headers.push(HeaderField {
        raw: slice(l.start, l.end),
        name: slice(l.start, l.start.saturating_add(name_len)),
        value: slice(vs, vs.saturating_add(value.len())),
        has_colon: true,
        folded: false,
    });
}

/// Offset of sub-slice `inner` within `outer` (0 if `inner` is not inside `outer`).
fn offset_in(outer: &[u8], inner: &[u8]) -> usize {
    let o = outer.as_ptr() as usize;
    let i = inner.as_ptr() as usize;
    if i >= o && i <= o.saturating_add(outer.len()) {
        i.saturating_sub(o)
    } else {
        0
    }
}

/// Parses trailer field lines (`raw` holds the trailer section, ending with its empty line).
pub(crate) fn parse_fields(raw: Bytes, base: usize, sink: &mut AnomalySink) -> Vec<HeaderField> {
    let mut fields = Vec::new();
    let mut local = AnomalySink::new(usize::MAX);
    for l in split_lines(&raw) {
        if l.is_empty_line() {
            break;
        }
        parse_header_line(&raw, &l, &mut fields, &mut local);
    }
    for a in local.finish() {
        sink.push(shift_offsets(a, base));
    }
    fields
}

fn shift_offsets(a: Anomaly, base: usize) -> Anomaly {
    let s = |o: usize| o.saturating_add(base);
    match a {
        Anomaly::ObsFold { header, offset } => Anomaly::ObsFold {
            header,
            offset: s(offset),
        },
        Anomaly::ContinuationWithoutHeader { header, offset } => {
            Anomaly::ContinuationWithoutHeader {
                header,
                offset: s(offset),
            }
        }
        Anomaly::InvalidHeaderNameByte {
            header,
            offset,
            byte,
        } => Anomaly::InvalidHeaderNameByte {
            header,
            offset: s(offset),
            byte,
        },
        Anomaly::InvalidHeaderValueByte {
            header,
            offset,
            byte,
        } => Anomaly::InvalidHeaderValueByte {
            header,
            offset: s(offset),
            byte,
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits::default()
    }

    fn parse(raw: &'static [u8]) -> (RequestHead, Vec<Anomaly>) {
        let mut s = AnomalySink::new(64);
        let mut sc = HeadScanner::new();
        let (http09, end) = match sc.scan(raw, &limits(), true) {
            Scan::Complete { http09, end } => (http09, end),
            _ => (false, raw.len()),
        };
        let h = parse_head(Bytes::from_static(&raw[..end]), http09, &mut s);
        (h, s.finish())
    }

    #[test]
    fn scanner_finds_end_incrementally() {
        let full = b"GET / HTTP/1.1\r\nHost: a\r\n\r\nNEXT";
        let mut sc = HeadScanner::new();
        for n in 1..full.len() {
            let r = sc.scan(&full[..n], &limits(), true);
            if n < 27 {
                assert_eq!(r, Scan::NeedMore, "at {n}");
            } else {
                assert_eq!(
                    r,
                    Scan::Complete {
                        end: 27,
                        http09: false
                    }
                );
                break;
            }
        }
    }

    #[test]
    fn scanner_leading_empty_lines_and_bare_lf() {
        let mut sc = HeadScanner::new();
        assert_eq!(
            sc.scan(b"\r\n\nGET / HTTP/1.0\n\n", &limits(), true),
            Scan::Complete {
                end: 19,
                http09: false
            }
        );
    }

    #[test]
    fn scanner_http09() {
        let mut sc = HeadScanner::new();
        assert_eq!(
            sc.scan(b"GET /\r\nrest", &limits(), true),
            Scan::Complete {
                end: 7,
                http09: true
            }
        );
        let mut sc = HeadScanner::new();
        assert_eq!(sc.scan(b"GET /\r\nrest", &limits(), false), Scan::NeedMore);
    }

    #[test]
    fn scanner_limits() {
        let l = Limits {
            max_request_line: 10,
            max_header_line: 8,
            max_headers: 2,
            max_head: 64,
            ..Limits::default()
        };
        let mut sc = HeadScanner::new();
        assert_eq!(
            sc.scan(b"GET /aaaaaaaaaaaaa", &l, true),
            Scan::Limit(Anomaly::RequestLineTooLong { limit: 10 })
        );
        let mut sc = HeadScanner::new();
        assert_eq!(
            sc.scan(b"GET / H\r\nA: 1\r\nB: 2\r\nC: 3\r\n", &l, true),
            Scan::Limit(Anomaly::TooManyHeaders { limit: 2 })
        );
        let mut sc = HeadScanner::new();
        assert_eq!(
            sc.scan(b"GET / H\r\nA: 123456789", &l, true),
            Scan::Limit(Anomaly::HeaderLineTooLong { line: 0, limit: 8 })
        );
    }

    #[test]
    fn clean_request_has_no_anomalies() {
        let (h, a) =
            parse(b"GET /index.html?q=1 HTTP/1.1\r\nHost: example\r\nUser-Agent: x\r\n\r\n");
        assert!(a.is_empty(), "{a:?}");
        assert_eq!(h.method, "GET");
        assert_eq!(h.target, "/index.html?q=1");
        assert_eq!(*h.version.as_ref().unwrap(), "HTTP/1.1");
        assert_eq!(h.parsed_version, Some(HttpVersion::HTTP_11));
        assert_eq!(h.target_form, TargetForm::Origin);
        assert_eq!(h.headers.len(), 2);
        assert_eq!(h.headers[1].name, "User-Agent");
        assert_eq!(h.headers[1].raw, "User-Agent: x\r\n");
        assert_eq!(h.terminator, "\r\n");
        assert!(h.complete);
    }

    #[test]
    fn header_casing_and_order_preserved() {
        let (h, _) = parse(b"GET / HTTP/1.1\r\nhOsT: a\r\nX-B: 2\r\nx-a:1\r\n\r\n");
        let names: Vec<_> = h.headers.iter().map(|f| f.name.clone()).collect();
        assert_eq!(
            names,
            vec![RawBytes::from("hOsT"), "X-B".into(), "x-a".into()]
        );
        assert_eq!(h.header("HOST").unwrap().value, "a");
        assert_eq!(h.headers[2].value, "1");
    }

    #[test]
    fn obs_fold_joined_and_raw_kept() {
        let (h, a) = parse(b"GET / HTTP/1.1\r\nHost: a\r\nX: one\r\n  two\r\n\ttwo2\r\n\r\n");
        assert_eq!(h.headers[1].value, "one two two2");
        assert_eq!(h.headers[1].raw, "X: one\r\n  two\r\n\ttwo2\r\n");
        assert!(h.headers[1].folded);
        assert_eq!(
            a,
            vec![
                Anomaly::ObsFold {
                    header: 1,
                    offset: 33
                },
                Anomaly::ObsFold {
                    header: 1,
                    offset: 40
                }
            ]
        );
    }

    #[test]
    fn various_anomalies() {
        let (h, a) = parse(b"G\x00T  * HTTP/1.1 \nHost : a\nhost: b\nNoColon\n: v\nX: \x01\n\n");
        assert_eq!(h.method, b"G\x00T".as_slice());
        assert_eq!(h.target, "*");
        assert!(a.contains(&Anomaly::InvalidMethodByte { offset: 1, byte: 0 }));
        assert!(a.contains(&Anomaly::RequestLineWhitespace { offset: 3 }));
        assert!(a.contains(&Anomaly::RequestLineWhitespace { offset: 15 }));
        assert!(a.contains(&Anomaly::AsteriskFormTarget {
            method_is_options: false
        }));
        assert!(a.contains(&Anomaly::WhitespaceBeforeColon { header: 0 }));
        assert!(a.contains(&Anomaly::DuplicateHost { count: 2 }));
        assert!(a.contains(&Anomaly::MissingColon { header: 2 }));
        assert!(a.contains(&Anomaly::EmptyHeaderName { header: 3 }));
        assert!(
            a.iter()
                .any(|x| matches!(x, Anomaly::InvalidHeaderValueByte { byte: 1, .. }))
        );
        assert!(a.iter().any(|x| matches!(x, Anomaly::BareLf { .. })));
        assert_eq!(h.headers[0].name, "Host");
    }

    #[test]
    fn target_forms() {
        let (h, a) = parse(b"GET http://x/y HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(h.target_form, TargetForm::Absolute);
        assert_eq!(a, vec![Anomaly::AbsoluteFormTarget]);
        let (h, a) = parse(b"CONNECT example.com:443 HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(h.target_form, TargetForm::Authority);
        assert_eq!(
            a,
            vec![Anomaly::AuthorityFormTarget {
                method_is_connect: true
            }]
        );
        let (_, a) = parse(b"CONNECT /x HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(a, vec![Anomaly::ConnectWithoutAuthority]);
        let (h, _) = parse(b"GET [::1]:80 HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(h.target_form, TargetForm::Authority);
        let (_, a) = parse(b"OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(
            a,
            vec![Anomaly::AsteriskFormTarget {
                method_is_options: true
            }]
        );
        let (_, a) = parse(b"GET foo HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(a, vec![Anomaly::UnrecognisedTargetForm]);
    }

    #[test]
    fn versions() {
        let (h, a) = parse(b"GET / http/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(h.parsed_version, None);
        assert_eq!(
            a,
            vec![Anomaly::BadVersion {
                raw: "http/1.1".into()
            }]
        );
        let (_, a) = parse(b"GET / HTTP/1.2\r\nHost: x\r\n\r\n");
        assert_eq!(a, vec![Anomaly::UnusualVersion { major: 1, minor: 2 }]);
        let (_, a) = parse(b"GET / HTTP/1.0\r\n\r\n");
        assert!(a.is_empty());
        let (_, a) = parse(b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(a, vec![Anomaly::MissingHost]);
        let (h, a) = parse(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        assert!(a.contains(&Anomaly::Http2Preface));
        assert_eq!(h.raw.len(), 18);
    }

    #[test]
    fn http09_and_missing_parts() {
        let (h, a) = parse(b"GET /\r\n");
        assert!(h.http09 && h.complete);
        assert_eq!(
            a,
            vec![Anomaly::MissingVersion, Anomaly::Http09SimpleRequest]
        );
        let (h, a) = parse(b"GET\r\n\r\n");
        assert_eq!(h.method, "GET");
        assert_eq!(a, vec![Anomaly::MissingTarget]);
        let (_, a) = parse(b" GET / HTTP/1.0\r\n\r\n");
        assert!(a.contains(&Anomaly::EmptyMethod));
    }

    #[test]
    fn whitespace_in_target() {
        let (h, a) = parse(b"GET /a b c HTTP/1.0\r\n\r\n");
        assert_eq!(h.target, "/a b c");
        assert_eq!(h.version.unwrap(), "HTTP/1.0");
        assert_eq!(a, vec![Anomaly::WhitespaceInTarget { offset: 6 }]);
    }

    #[test]
    fn leading_lines_and_bare_cr() {
        let (h, a) = parse(b"\r\n\r\nGET / HTTP/1.0\r\nX: a\rb\r\n\r\n");
        assert_eq!(h.leading, "\r\n\r\n");
        assert_eq!(h.request_line, "GET / HTTP/1.0\r\n");
        assert_eq!(
            a,
            vec![
                Anomaly::BareCr { offset: 24 },
                Anomaly::LeadingEmptyLines { count: 2 }
            ]
        );
    }

    #[test]
    fn partial_head_parses_best_effort() {
        let mut s = AnomalySink::new(64);
        let h = parse_head(
            Bytes::from_static(b"POST /x HTTP/1.1\r\nHost: a\r\nCont"),
            false,
            &mut s,
        );
        assert!(!h.complete);
        assert_eq!(h.headers.len(), 2);
        assert_eq!(h.headers[1].name, "Cont");
        assert!(!h.headers[1].has_colon);
    }

    #[test]
    fn continuation_without_header() {
        let (h, a) = parse(b"GET / HTTP/1.0\r\n  folded\r\n\r\n");
        assert_eq!(h.headers[0].value, "folded");
        assert_eq!(
            a,
            vec![Anomaly::ContinuationWithoutHeader {
                header: 0,
                offset: 16
            }]
        );
    }
}
