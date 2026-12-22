//! A tolerant HTTP/1.x request parser that never fails.
//!
//! It records *where* each component is (byte spans into the raw request) rather than copying
//! it, and notes every deviation from the grammar as a [`ParseAnomaly`] instead of rejecting
//! the input. It is linear in the input: every byte is visited a bounded number of times.

use serde::{Deserialize, Serialize};

use crate::span::{Span, lossy_name};

/// Caps applied by the parser.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpLimits {
    /// Header lines kept; further lines are skipped (and noted).
    pub max_headers: usize,
    /// Query pairs kept; further pairs are skipped (and noted).
    pub max_query_pairs: usize,
    /// Anomalies kept.
    pub max_anomalies: usize,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            max_headers: 256,
            max_query_pairs: 256,
            max_anomalies: 64,
        }
    }
}

/// A deviation from the HTTP/1.x request grammar.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Empty lines before the request line.
    LeadingEmptyLines,
    /// A line ended by LF without CR.
    BareLf,
    /// A CR not followed by LF.
    BareCr,
    /// The input ends inside the request line.
    NoLineTerminator,
    /// No empty line ends the header block.
    UnterminatedHeaders,
    /// More than three space-separated tokens in the request line.
    ExtraRequestLineTokens,
    /// A horizontal tab separates request-line tokens.
    TabInRequestLine,
    /// No protocol version (HTTP/0.9 shape).
    MissingVersion,
    /// A version other than `HTTP/1.0` or `HTTP/1.1`.
    UnusualVersion,
    /// A method that is empty or contains non-token or lower-case characters.
    UnusualMethod,
    /// An empty request target.
    EmptyTarget,
    /// A target that is neither origin-form, absolute-form nor `*`.
    RelativeTarget,
    /// An absolute-form target (proxy request).
    AbsoluteFormTarget,
    /// A `#fragment` in the target (clients never send one).
    FragmentInTarget,
    /// A header line starting with whitespace (obsolete line folding).
    ObsFold,
    /// A header line without a colon.
    MalformedHeaderLine,
    /// Whitespace between a header name and its colon.
    WhitespaceBeforeColon,
    /// A header line starting with a colon.
    EmptyHeaderName,
    /// A header name with a character outside the token set.
    IllegalHeaderNameChar,
    /// A control character (other than tab) in a header value.
    ControlCharInHeaderValue,
    /// A NUL byte in the request line or header block.
    NulByte,
    /// More header lines than the parser keeps.
    HeadersTruncated,
    /// More query pairs than the parser keeps.
    QueryTruncated,
}

/// One anomaly and where it was seen.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseAnomaly {
    /// What.
    pub kind: AnomalyKind,
    /// Where.
    pub span: Span,
}

/// One header line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    /// The name as sent (empty for a folded continuation line).
    pub name: Span,
    /// The value without surrounding spaces and tabs.
    pub value: Span,
    /// The whole line, without its terminator.
    pub line: Span,
}

/// One `key[=value]` pair of the query string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryPair {
    /// Key bytes (raw, still encoded).
    pub key: Span,
    /// Value bytes, when there is an `=`.
    pub value: Option<Span>,
    /// The whole pair.
    pub pair: Span,
}

/// Broad class of a request body, from its content type and a sniff of its first bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyClass {
    /// No body.
    Empty,
    /// `application/x-www-form-urlencoded`.
    Form,
    /// JSON.
    Json,
    /// XML or SOAP.
    Xml,
    /// `multipart/*`.
    Multipart,
    /// Other printable text.
    Text,
    /// Binary or undeclared non-text content.
    Binary,
}

impl BodyClass {
    /// Short name used in templates.
    pub fn name(self) -> &'static str {
        match self {
            BodyClass::Empty => "empty",
            BodyClass::Form => "form",
            BodyClass::Json => "json",
            BodyClass::Xml => "xml",
            BodyClass::Multipart => "multipart",
            BodyClass::Text => "text",
            BodyClass::Binary => "binary",
        }
    }

    /// True when the body is expected to be text.
    pub fn expects_text(self) -> bool {
        matches!(
            self,
            BodyClass::Form | BodyClass::Json | BodyClass::Xml | BodyClass::Text
        )
    }
}

/// Parsed view of an HTTP/1.x request. All fields are spans into the raw bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpView {
    /// The first line, without its terminator.
    pub request_line: Span,
    /// Method token.
    pub method: Span,
    /// The target as sent (may contain spaces when the request line had extra tokens).
    pub target: Span,
    /// Version token (`HTTP/1.1`).
    pub version: Option<Span>,
    /// Path component of the target.
    pub path: Span,
    /// Query, without the `?`.
    pub query: Option<Span>,
    /// Fragment, without the `#`.
    pub fragment: Option<Span>,
    /// Query pairs (capped).
    pub query_pairs: Vec<QueryPair>,
    /// Header lines in order (capped).
    pub headers: Vec<Header>,
    /// From the start of the input to the end of the empty line closing the headers.
    pub head: Span,
    /// Body: everything after the head.
    pub body: Span,
    /// True when the header block was closed by an empty line.
    pub headers_terminated: bool,
    /// Header lines or query pairs beyond the caps were left out of this view.
    pub cut: bool,
    /// Grammar anomalies (capped).
    pub anomalies: Vec<ParseAnomaly>,
}

/// Parses `raw` as an HTTP/1.x request. Never fails; see [`HttpView::anomalies`].
pub fn parse_http(raw: &[u8], limits: &HttpLimits) -> HttpView {
    let mut p = Parser {
        raw,
        limits,
        view: HttpView::default(),
        seen_bare_lf: false,
        seen_bare_cr: false,
        seen_nul: false,
        seen_ctl: false,
    };
    p.run();
    p.view
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Term {
    CrLf,
    Lf,
    None,
}

struct Parser<'a> {
    raw: &'a [u8],
    limits: &'a HttpLimits,
    view: HttpView,
    seen_bare_lf: bool,
    seen_bare_cr: bool,
    seen_nul: bool,
    seen_ctl: bool,
}

impl Parser<'_> {
    fn anomaly(&mut self, kind: AnomalyKind, span: Span) {
        if self.view.anomalies.len() < self.limits.max_anomalies {
            self.view.anomalies.push(ParseAnomaly { kind, span });
        }
    }

    fn byte(&self, i: usize) -> u8 {
        self.raw.get(i).copied().unwrap_or(0)
    }

    /// The line starting at `pos` (without terminator), the start of the next line, and how
    /// the line ended.
    fn next_line(&mut self, pos: usize) -> (Span, usize, Term) {
        let len = self.raw.len();
        let rest = self.raw.get(pos..).unwrap_or(&[]);
        match rest.iter().position(|&b| b == b'\n') {
            Some(rel) => {
                let lf = pos.saturating_add(rel);
                let next = lf.saturating_add(1);
                if lf > pos && self.byte(lf.saturating_sub(1)) == b'\r' {
                    (Span::new(pos, lf.saturating_sub(1)), next, Term::CrLf)
                } else {
                    if !self.seen_bare_lf {
                        self.seen_bare_lf = true;
                        self.anomaly(AnomalyKind::BareLf, Span::new(lf, next));
                    }
                    (Span::new(pos, lf), next, Term::Lf)
                }
            }
            None => (Span::new(pos, len), len, Term::None),
        }
    }

    /// Notes bare CR, NUL and other control bytes inside a head line.
    fn scan_controls(&mut self, line: Span, header_value: bool) {
        let bytes = line.slice(self.raw);
        for (i, &b) in bytes.iter().enumerate() {
            let at = line.start.saturating_add(i);
            let sp = Span::new(at, at.saturating_add(1));
            if b == b'\r' && !self.seen_bare_cr {
                self.seen_bare_cr = true;
                self.anomaly(AnomalyKind::BareCr, sp);
            } else if b == 0 && !self.seen_nul {
                self.seen_nul = true;
                self.anomaly(AnomalyKind::NulByte, sp);
            } else if header_value
                && ((b < 0x20 && b != b'\t' && b != b'\r' && b != 0) || b == 0x7f)
                && !self.seen_ctl
            {
                self.seen_ctl = true;
                self.anomaly(AnomalyKind::ControlCharInHeaderValue, sp);
            }
        }
    }

    fn run(&mut self) {
        let len = self.raw.len();
        let mut pos = 0usize;
        // Empty lines before the request line.
        let mut leading = false;
        loop {
            match (self.raw.get(pos), self.raw.get(pos.saturating_add(1))) {
                (Some(b'\r'), Some(b'\n')) => pos = pos.saturating_add(2),
                (Some(b'\n'), _) => pos = pos.saturating_add(1),
                _ => break,
            }
            leading = true;
        }
        if leading {
            self.anomaly(AnomalyKind::LeadingEmptyLines, Span::new(0, pos));
        }

        let (line, next, term) = self.next_line(pos);
        self.view.request_line = line;
        if term == Term::None {
            self.anomaly(AnomalyKind::NoLineTerminator, line);
        }
        self.scan_controls(line, false);
        self.request_line(line);

        // Header block.
        let mut pos = next;
        let mut terminated = false;
        let mut kept_all = true;
        let mut body_start = len;
        if term != Term::None {
            loop {
                if pos >= len {
                    break;
                }
                let (line, next, term) = self.next_line(pos);
                if line.is_empty() && term != Term::None {
                    terminated = true;
                    body_start = next;
                    break;
                }
                if self.view.headers.len() < self.limits.max_headers {
                    self.header_line(line);
                } else if kept_all {
                    kept_all = false;
                    self.view.cut = true;
                    self.anomaly(AnomalyKind::HeadersTruncated, line);
                }
                pos = next;
                if term == Term::None {
                    break;
                }
            }
        }
        if !terminated {
            self.anomaly(AnomalyKind::UnterminatedHeaders, Span::new(len, len));
        }
        self.view.headers_terminated = terminated;
        self.view.head = Span::new(0, body_start.min(len));
        self.view.body = Span::new(body_start.min(len), len);
    }

    fn request_line(&mut self, line: Span) {
        // Tokens separated by SP or HTAB; keep the first and the last two boundaries.
        let bytes = line.slice(self.raw);
        let mut tokens: Vec<Span> = Vec::new();
        let mut count = 0usize;
        let mut start: Option<usize> = None;
        let mut tab_seen = false;
        for (i, &b) in bytes.iter().enumerate() {
            let at = line.start.saturating_add(i);
            if b == b' ' || b == b'\t' {
                if b == b'\t' && !tab_seen {
                    tab_seen = true;
                }
                if let Some(s) = start.take() {
                    count = count.saturating_add(1);
                    push_token(&mut tokens, Span::new(s, at));
                }
            } else if start.is_none() {
                start = Some(at);
            }
        }
        if let Some(s) = start {
            count = count.saturating_add(1);
            push_token(&mut tokens, Span::new(s, line.end));
        }
        if tab_seen {
            self.anomaly(AnomalyKind::TabInRequestLine, line);
        }

        let first = tokens.first().copied();
        let method = first.unwrap_or(Span::new(line.start, line.start));
        self.view.method = method;
        let mbytes = method.slice(self.raw);
        if mbytes.is_empty()
            || !mbytes
                .iter()
                .all(|&b| b.is_ascii_uppercase() || b == b'-' || b == b'_')
        {
            self.anomaly(AnomalyKind::UnusualMethod, method);
        }

        // tokens holds: first, second, and the last token (when count >= 3).
        let last = tokens.last().copied();
        let looks_version = |s: Span, raw: &[u8]| {
            let b = s.slice(raw);
            b.len() >= 5 && b.get(..5).is_some_and(|p| p.eq_ignore_ascii_case(b"HTTP/"))
        };
        let (target, version) = match (count, tokens.get(1).copied(), last) {
            (0 | 1, _, _) => (Span::new(method.end, method.end), None),
            (2, Some(t), _) => {
                if looks_version(t, self.raw) {
                    (Span::new(t.start, t.start), Some(t))
                } else {
                    (t, None)
                }
            }
            (_, Some(t), Some(v)) => {
                if looks_version(v, self.raw) {
                    // Spaces inside the target: everything between method and version.
                    let prev_end = self.trim_end(Span::new(t.start, v.start));
                    (prev_end, Some(v))
                } else {
                    (Span::new(t.start, line.end), None)
                }
            }
            _ => (Span::new(method.end, method.end), None),
        };
        if count > 3 {
            self.anomaly(AnomalyKind::ExtraRequestLineTokens, line);
        }
        self.view.target = target;
        self.view.version = version;
        match version {
            None => self.anomaly(AnomalyKind::MissingVersion, line),
            Some(v) => {
                let vb = v.slice(self.raw);
                if vb != b"HTTP/1.1" && vb != b"HTTP/1.0" {
                    self.anomaly(AnomalyKind::UnusualVersion, v);
                }
            }
        }
        self.target(target);
    }

    fn trim_end(&self, s: Span) -> Span {
        let mut end = s.end;
        while end > s.start && matches!(self.byte(end.saturating_sub(1)), b' ' | b'\t') {
            end = end.saturating_sub(1);
        }
        Span::new(s.start, end)
    }

    fn target(&mut self, target: Span) {
        let t = target.slice(self.raw);
        if t.is_empty() {
            self.anomaly(AnomalyKind::EmptyTarget, target);
            self.view.path = target;
            return;
        }
        // Where the path starts.
        let path_start_rel = if t.first() == Some(&b'/') || t == b"*" {
            0
        } else if let Some(scheme_end) = find(t, b"://") {
            self.anomaly(AnomalyKind::AbsoluteFormTarget, target);
            let after = scheme_end.saturating_add(3);
            let rest = t.get(after..).unwrap_or(&[]);
            match rest
                .iter()
                .position(|&b| b == b'/' || b == b'?' || b == b'#')
            {
                Some(p) => after.saturating_add(p),
                None => t.len(),
            }
        } else {
            self.anomaly(AnomalyKind::RelativeTarget, target);
            0
        };
        let path_start = target.start.saturating_add(path_start_rel);
        let rest = t.get(path_start_rel..).unwrap_or(&[]);
        let q = rest.iter().position(|&b| b == b'?');
        let h = rest.iter().position(|&b| b == b'#');
        let path_end_rel = match (q, h) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => rest.len(),
        };
        self.view.path = Span::new(path_start, path_start.saturating_add(path_end_rel));
        if let Some(hash) = h {
            let fs = path_start.saturating_add(hash);
            self.view.fragment = Some(Span::new(fs.saturating_add(1), target.end));
            self.anomaly(AnomalyKind::FragmentInTarget, Span::new(fs, target.end));
        }
        if let Some(qm) = q
            && h.is_none_or(|hh| qm < hh)
        {
            let qs = path_start.saturating_add(qm).saturating_add(1);
            let qe = match h {
                Some(hh) => path_start.saturating_add(hh),
                None => target.end,
            };
            let query = Span::new(qs, qe);
            self.view.query = Some(query);
            self.query_pairs(query);
        }
    }

    fn query_pairs(&mut self, query: Span) {
        let bytes = query.slice(self.raw);
        let mut start = 0usize;
        let mut truncated = false;
        let n = bytes.len();
        let mut i = 0usize;
        while i <= n {
            let at_end = i == n;
            if at_end || bytes.get(i) == Some(&b'&') {
                if i > start {
                    let pair = Span::new(
                        query.start.saturating_add(start),
                        query.start.saturating_add(i),
                    );
                    if self.view.query_pairs.len() < self.limits.max_query_pairs {
                        let pb = pair.slice(self.raw);
                        let (key, value) = match pb.iter().position(|&b| b == b'=') {
                            Some(eq) => (
                                Span::new(pair.start, pair.start.saturating_add(eq)),
                                Some(Span::new(
                                    pair.start.saturating_add(eq).saturating_add(1),
                                    pair.end,
                                )),
                            ),
                            None => (pair, None),
                        };
                        self.view.query_pairs.push(QueryPair { key, value, pair });
                    } else if !truncated {
                        truncated = true;
                        self.view.cut = true;
                        self.anomaly(AnomalyKind::QueryTruncated, pair);
                    }
                }
                start = i.saturating_add(1);
            }
            i = i.saturating_add(1);
        }
    }

    fn header_line(&mut self, line: Span) {
        let bytes = line.slice(self.raw);
        if matches!(bytes.first(), Some(b' ' | b'\t')) {
            self.anomaly(AnomalyKind::ObsFold, line);
            let value = trim_ows(self.raw, line);
            self.scan_controls(value, true);
            self.view.headers.push(Header {
                name: Span::new(line.start, line.start),
                value,
                line,
            });
            return;
        }
        match bytes.iter().position(|&b| b == b':') {
            None => {
                self.anomaly(AnomalyKind::MalformedHeaderLine, line);
                self.scan_controls(line, true);
                self.view.headers.push(Header {
                    name: line,
                    value: Span::new(line.end, line.end),
                    line,
                });
            }
            Some(colon) => {
                let name = Span::new(line.start, line.start.saturating_add(colon));
                let nb = name.slice(self.raw);
                if nb.is_empty() {
                    self.anomaly(AnomalyKind::EmptyHeaderName, line);
                } else {
                    if matches!(nb.last(), Some(b' ' | b'\t')) {
                        self.anomaly(AnomalyKind::WhitespaceBeforeColon, name);
                    }
                    let trimmed = trim_ows(self.raw, name).slice(self.raw);
                    if !trimmed.iter().all(|&b| is_tchar(b)) {
                        self.anomaly(AnomalyKind::IllegalHeaderNameChar, name);
                    }
                }
                let value = trim_ows(
                    self.raw,
                    Span::new(line.start.saturating_add(colon).saturating_add(1), line.end),
                );
                self.scan_controls(name, false);
                self.scan_controls(value, true);
                self.view.headers.push(Header { name, value, line });
            }
        }
    }
}

fn push_token(tokens: &mut Vec<Span>, s: Span) {
    // Keep first, second and the latest token only: bounded memory on long request lines.
    if tokens.len() < 3 {
        tokens.push(s);
    } else if let Some(last) = tokens.last_mut() {
        *last = s;
    }
}

/// RFC 9110 `tchar`.
pub fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// The span without leading and trailing spaces and tabs.
pub fn trim_ows(raw: &[u8], s: Span) -> Span {
    let b = s.slice(raw);
    let start = b
        .iter()
        .position(|&c| c != b' ' && c != b'\t')
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|&c| c != b' ' && c != b'\t')
        .map(|p| p.saturating_add(1))
        .unwrap_or(start);
    Span::new(
        s.start.saturating_add(start),
        s.start.saturating_add(end.max(start)),
    )
}

/// First position of `needle` in `hay` (naive; callers use it on short slices only).
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

impl HttpView {
    /// Lower-case, lossy, capped header name.
    pub fn header_name(&self, raw: &[u8], h: &Header) -> String {
        lossy_name(trim_ows(raw, h.name).slice(raw), 64).to_ascii_lowercase()
    }

    /// Headers whose name equals `name` (ASCII case-insensitive, surrounding whitespace ignored).
    pub fn headers_named<'v>(
        &'v self,
        raw: &'v [u8],
        name: &'v str,
    ) -> impl Iterator<Item = &'v Header> + 'v {
        self.headers.iter().filter(move |h| {
            trim_ows(raw, h.name)
                .slice(raw)
                .eq_ignore_ascii_case(name.as_bytes())
        })
    }

    /// Value of the first header named `name`.
    pub fn header_value<'r>(&self, raw: &'r [u8], name: &str) -> Option<&'r [u8]> {
        self.headers_named(raw, name)
            .next()
            .map(|h| h.value.slice(raw))
    }

    /// Lossy method string (capped).
    pub fn method_str(&self, raw: &[u8]) -> String {
        lossy_name(self.method.slice(raw), 32)
    }

    /// Body class from `Content-Type` and a sniff of the first bytes.
    pub fn body_class(&self, raw: &[u8]) -> BodyClass {
        self.body_class_of(raw, self.body.slice(raw))
    }

    /// Body class of `body` (for example the decoded body, see [`crate::body`]) from this
    /// request's `Content-Type` and a sniff of its first bytes.
    pub fn body_class_of(&self, raw: &[u8], body: &[u8]) -> BodyClass {
        if body.is_empty() {
            return BodyClass::Empty;
        }
        let ct = self
            .header_value(raw, "content-type")
            .map(|v| v.to_ascii_lowercase())
            .unwrap_or_default();
        let has = |s: &[u8]| find(&ct, s).is_some();
        if has(b"multipart/") {
            BodyClass::Multipart
        } else if has(b"x-www-form-urlencoded") {
            BodyClass::Form
        } else if has(b"json") {
            BodyClass::Json
        } else if has(b"xml") {
            BodyClass::Xml
        } else if has(b"text/") {
            BodyClass::Text
        } else if has(b"octet-stream") || has(b"application/x-java") || has(b"image/") {
            BodyClass::Binary
        } else {
            sniff(body)
        }
    }

    /// The user name of an `Authorization: Basic` header, if one decodes.
    pub fn basic_auth_user(&self, raw: &[u8]) -> Option<String> {
        let v = self.header_value(raw, "authorization")?;
        let rest = v.get(..6).filter(|p| p.eq_ignore_ascii_case(b"basic "))?;
        let _ = rest;
        let token = v.get(6..)?;
        let token = token.get(..token.len().min(1024))?;
        let decoded = crate::decode::base64_decode_prefix(token, 768)?;
        let user = match decoded.iter().position(|&b| b == b':') {
            Some(p) => decoded.get(..p)?,
            None => &decoded[..],
        };
        (!user.is_empty()).then(|| lossy_name(user, 128))
    }
}

fn sniff(body: &[u8]) -> BodyClass {
    let head = body.get(..body.len().min(512)).unwrap_or(&[]);
    let first = head.iter().find(|b| !b.is_ascii_whitespace()).copied();
    let printable = head
        .iter()
        .filter(|&&b| (0x20..0x7f).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t')
        .count();
    let mostly_text = printable.saturating_mul(10) >= head.len().saturating_mul(9);
    match first {
        Some(b'{' | b'[') if mostly_text => BodyClass::Json,
        Some(b'<') if mostly_text => BodyClass::Xml,
        _ if mostly_text && head.contains(&b'=') && !head.contains(&b' ') => BodyClass::Form,
        _ if mostly_text => BodyClass::Text,
        _ => BodyClass::Binary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(v: &HttpView) -> Vec<AnomalyKind> {
        v.anomalies.iter().map(|a| a.kind).collect()
    }

    #[test]
    fn parses_well_formed_request() {
        let raw = b"POST /a/b?x=1&y&z=%41 HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nu=1";
        let v = parse_http(raw, &HttpLimits::default());
        assert_eq!(v.method.slice(raw), b"POST");
        assert_eq!(v.path.slice(raw), b"/a/b");
        assert_eq!(v.query.map(|q| q.slice(raw)), Some(&b"x=1&y&z=%41"[..]));
        assert_eq!(v.query_pairs.len(), 3);
        assert_eq!(v.query_pairs[1].value, None);
        assert_eq!(v.headers.len(), 2);
        assert_eq!(v.header_value(raw, "HOST"), Some(&b"h"[..]));
        assert_eq!(v.body.slice(raw), b"u=1");
        assert_eq!(v.body_class(raw), BodyClass::Form);
        assert!(v.anomalies.is_empty(), "{:?}", v.anomalies);
    }

    #[test]
    fn tolerates_garbage() {
        let raw = b"\r\n\x00\x01get  /x y z HTTP/9\nBad header\n X: folded\nA :b\n";
        let v = parse_http(raw, &HttpLimits::default());
        let k = kinds(&v);
        for want in [
            AnomalyKind::LeadingEmptyLines,
            AnomalyKind::BareLf,
            AnomalyKind::NulByte,
            AnomalyKind::UnusualMethod,
            AnomalyKind::ExtraRequestLineTokens,
            AnomalyKind::UnusualVersion,
            AnomalyKind::MalformedHeaderLine,
            AnomalyKind::ObsFold,
            AnomalyKind::WhitespaceBeforeColon,
            AnomalyKind::UnterminatedHeaders,
        ] {
            assert!(k.contains(&want), "missing {want:?} in {k:?}");
        }
        assert_eq!(v.target.slice(raw), b"/x y z");
    }

    #[test]
    fn absolute_form_and_fragment() {
        let raw = b"GET http://example.test/p/q?a=b#frag HTTP/1.1\r\n\r\n";
        let v = parse_http(raw, &HttpLimits::default());
        assert_eq!(v.path.slice(raw), b"/p/q");
        assert_eq!(v.query.map(|q| q.slice(raw)), Some(&b"a=b"[..]));
        assert_eq!(v.fragment.map(|q| q.slice(raw)), Some(&b"frag"[..]));
        assert!(kinds(&v).contains(&AnomalyKind::AbsoluteFormTarget));
    }

    #[test]
    fn basic_auth_user_is_extracted() {
        // "svc_test:pw" in base64.
        let raw = b"GET / HTTP/1.1\r\nAuthorization: Basic c3ZjX3Rlc3Q6cHc=\r\n\r\n";
        let v = parse_http(raw, &HttpLimits::default());
        assert_eq!(v.basic_auth_user(raw).as_deref(), Some("svc_test"));
    }

    #[test]
    fn empty_and_tiny_inputs() {
        for raw in [&b""[..], b"\n", b"G", b"GET", b"GET /", b"\r\n\r\n"] {
            let v = parse_http(raw, &HttpLimits::default());
            assert!(v.body.within(raw.len()));
            assert!(v.path.within(raw.len()));
        }
    }
}
