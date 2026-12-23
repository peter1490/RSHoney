//! RESP2 / RESP3 values and requests (multibulk and inline), with streaming bounds.
//!
//! Parsing never allocates for a declared length before checking it against [`Limits`], and
//! returns `Ok(None)` on partial input so the caller can read more. Every byte is kept: request
//! arguments are binary-safe [`Bytes`] slices of the input.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

/// A RESP value. RESP3-only types are downgraded by [`Value::for_protocol`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// `+text`
    Simple(Bytes),
    /// `-text`
    Error(Bytes),
    /// `:n`
    Integer(i64),
    /// `$len` bulk string.
    Bulk(Bytes),
    /// `$-1` (RESP2 null bulk).
    NullBulk,
    /// `*n` array.
    Array(Vec<Value>),
    /// `*-1` (RESP2 null array).
    NullArray,
    /// `_` (RESP3 null; `$-1` in RESP2).
    Null,
    /// `#t` / `#f` (RESP3; `:1` / `:0` in RESP2).
    Boolean(bool),
    /// `,text` (RESP3; bulk string in RESP2). Kept as text for byte-exactness.
    Double(String),
    /// `(digits` (RESP3; bulk string in RESP2).
    BigNumber(String),
    /// `!len` (RESP3; error in RESP2).
    BulkError(Bytes),
    /// `=len fmt:text` (RESP3; bulk string in RESP2).
    Verbatim {
        /// Three-byte format, e.g. `txt`.
        format: [u8; 3],
        /// Text.
        text: Bytes,
    },
    /// `%n` (RESP3; flat array in RESP2).
    Map(Vec<(Value, Value)>),
    /// `~n` (RESP3; array in RESP2).
    Set(Vec<Value>),
    /// `|n` attribute map (RESP3; dropped in RESP2).
    Attribute(Vec<(Value, Value)>),
    /// `>n` push (RESP3; array in RESP2).
    Push(Vec<Value>),
}

impl Value {
    /// `+text`.
    pub fn simple(s: impl Into<Bytes>) -> Self {
        Value::Simple(s.into())
    }

    /// `-text`.
    pub fn error(s: impl Into<Bytes>) -> Self {
        Value::Error(s.into())
    }

    /// Bulk string.
    pub fn bulk(s: impl Into<Bytes>) -> Self {
        Value::Bulk(s.into())
    }

    /// Bulk string from text.
    pub fn text(s: &str) -> Self {
        Value::Bulk(Bytes::copy_from_slice(s.as_bytes()))
    }

    /// Is an error reply.
    pub fn is_error(&self) -> bool {
        matches!(self, Value::Error(_) | Value::BulkError(_))
    }

    /// The value as the given protocol version sends it (2 downgrades RESP3 types).
    pub fn for_protocol(self, proto: u8) -> Value {
        if proto >= 3 {
            return self.resp3();
        }
        match self {
            Value::Null => Value::NullBulk,
            Value::Boolean(b) => Value::Integer(i64::from(b)),
            Value::Double(d) => Value::Bulk(Bytes::from(d.into_bytes())),
            Value::BigNumber(d) => Value::Bulk(Bytes::from(d.into_bytes())),
            Value::BulkError(e) => Value::Error(e),
            Value::Verbatim { text, .. } => Value::Bulk(text),
            Value::Map(kv) | Value::Attribute(kv) => Value::Array(
                kv.into_iter()
                    .flat_map(|(k, v)| [k.for_protocol(proto), v.for_protocol(proto)])
                    .collect(),
            ),
            Value::Set(v) | Value::Push(v) | Value::Array(v) => {
                Value::Array(v.into_iter().map(|x| x.for_protocol(proto)).collect())
            }
            other => other,
        }
    }

    /// RESP3 has a single null: RESP2 null bulk strings and arrays become `_`.
    fn resp3(self) -> Value {
        match self {
            Value::NullBulk | Value::NullArray => Value::Null,
            Value::Array(v) => Value::Array(v.into_iter().map(Value::resp3).collect()),
            Value::Set(v) => Value::Set(v.into_iter().map(Value::resp3).collect()),
            Value::Push(v) => Value::Push(v.into_iter().map(Value::resp3).collect()),
            Value::Map(kv) => Value::Map(
                kv.into_iter()
                    .map(|(k, v)| (k.resp3(), v.resp3()))
                    .collect(),
            ),
            Value::Attribute(kv) => Value::Attribute(
                kv.into_iter()
                    .map(|(k, v)| (k.resp3(), v.resp3()))
                    .collect(),
            ),
            other => other,
        }
    }

    /// The payload bytes of the value and of everything in it: never more than its wire
    /// encoding takes. Reads lengths only.
    pub(crate) fn payload_len(&self) -> usize {
        fn all<'a>(v: impl Iterator<Item = &'a Value>) -> usize {
            v.fold(0usize, |n, x| n.saturating_add(x.payload_len()))
        }
        // Every value takes a type byte and CRLF.
        3usize.saturating_add(match self {
            Value::Simple(b) | Value::Error(b) | Value::Bulk(b) | Value::BulkError(b) => b.len(),
            Value::Verbatim { text, .. } => text.len(),
            Value::Double(s) | Value::BigNumber(s) => s.len(),
            Value::Array(v) | Value::Set(v) | Value::Push(v) => all(v.iter()),
            Value::Map(kv) | Value::Attribute(kv) => all(kv.iter().flat_map(|(k, v)| [k, v])),
            Value::Integer(_)
            | Value::NullBulk
            | Value::NullArray
            | Value::Null
            | Value::Boolean(_) => 0,
        })
    }

    /// Appends the wire encoding.
    pub fn encode(&self, out: &mut Vec<u8>) {
        fn line(out: &mut Vec<u8>, prefix: u8, body: &[u8]) {
            out.push(prefix);
            out.extend_from_slice(body);
            out.extend_from_slice(b"\r\n");
        }
        fn blob(out: &mut Vec<u8>, prefix: u8, body: &[u8]) {
            line(out, prefix, body.len().to_string().as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\r\n");
        }
        match self {
            Value::Simple(s) => line(out, b'+', &sanitize_line(s)),
            Value::Error(s) => line(out, b'-', &sanitize_line(s)),
            Value::Integer(n) => line(out, b':', n.to_string().as_bytes()),
            Value::Bulk(b) => blob(out, b'$', b),
            Value::NullBulk => out.extend_from_slice(b"$-1\r\n"),
            Value::NullArray => out.extend_from_slice(b"*-1\r\n"),
            Value::Null => out.extend_from_slice(b"_\r\n"),
            Value::Boolean(b) => out.extend_from_slice(if *b { b"#t\r\n" } else { b"#f\r\n" }),
            Value::Double(d) => line(out, b',', d.as_bytes()),
            Value::BigNumber(d) => line(out, b'(', d.as_bytes()),
            Value::BulkError(b) => blob(out, b'!', b),
            Value::Verbatim { format, text } => {
                let mut body = format.to_vec();
                body.push(b':');
                body.extend_from_slice(text);
                blob(out, b'=', &body);
            }
            Value::Array(v) | Value::Set(v) | Value::Push(v) => {
                let p = match self {
                    Value::Set(_) => b'~',
                    Value::Push(_) => b'>',
                    _ => b'*',
                };
                line(out, p, v.len().to_string().as_bytes());
                for x in v {
                    x.encode(out);
                }
            }
            Value::Map(kv) | Value::Attribute(kv) => {
                let p = if matches!(self, Value::Map(_)) {
                    b'%'
                } else {
                    b'|'
                };
                line(out, p, kv.len().to_string().as_bytes());
                for (k, v) in kv {
                    k.encode(out);
                    v.encode(out);
                }
            }
        }
    }

    /// The wire encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::new();
        self.encode(&mut v);
        v
    }
}

/// Simple strings and errors cannot carry CR or LF.
fn sanitize_line(s: &[u8]) -> Vec<u8> {
    s.iter()
        .map(|&b| if b == b'\r' || b == b'\n' { b' ' } else { b })
        .collect()
}

/// Bounds applied while parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Largest bulk string.
    pub max_bulk_len: usize,
    /// Most elements in a request array (or any aggregate).
    pub max_multibulk_len: usize,
    /// Longest inline request or header line.
    pub max_inline_len: usize,
    /// Deepest aggregate nesting (values only; requests are flat).
    pub max_depth: usize,
}

/// Why input was refused. The engine maps each kind to the persona's error text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProtoError {
    /// The array header is not a number or is over the limit.
    #[error("invalid multibulk length")]
    InvalidMultibulkLength,
    /// A bulk header is not a number or is over the limit.
    #[error("invalid bulk length")]
    InvalidBulkLength,
    /// An array element did not start with `$`.
    #[error("expected '$', got {got:#04x}")]
    ExpectedDollar {
        /// The byte found.
        got: u8,
    },
    /// Inline request with unbalanced quotes.
    #[error("unbalanced quotes in request")]
    UnbalancedQuotes,
    /// Inline request (or header line) longer than allowed.
    #[error("too big inline request")]
    InlineTooBig,
    /// A bulk string not followed by CRLF.
    #[error("bulk string not terminated")]
    BadTerminator,
    /// Nesting deeper than allowed.
    #[error("nesting too deep")]
    TooDeep,
    /// Unknown type byte (value parser only).
    #[error("unknown type byte {byte:#04x}")]
    UnknownType {
        /// The byte.
        byte: u8,
    },
    /// Malformed value (value parser only).
    #[error("malformed value")]
    Malformed,
    /// `redis` dialect: no CR within the inline limit after `*`.
    #[error("too big mbulk count string")]
    MbulkCountTooBig,
    /// `redis` dialect: no CR within the inline limit after `$`.
    #[error("too big bulk count string")]
    BulkCountTooBig,
}

/// Request framing rules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireDialect {
    /// Strict framing: header lines end at LF, a bulk payload must be followed by CRLF, a line
    /// longer than `max_inline_len` is refused even when complete.
    #[default]
    Strict,
    /// The Redis server's own rules: multibulk and bulk headers end at the first CR (the
    /// search stops at a NUL byte, and the byte after the CR is skipped unchecked); the two
    /// bytes after a bulk payload are skipped unchecked; lengths follow `string2ll` (no sign
    /// `+`, no leading zero, at most 20 characters); an inline request ends at the first LF
    /// (the search stops at a NUL byte, so such a request never completes); the inline,
    /// multibulk-count and bulk-count limits apply only while no terminator has arrived.
    Redis,
}

/// One client request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// Arguments, the command name first. Binary-safe.
    pub args: Vec<Bytes>,
    /// Sent as an inline command rather than a multibulk array.
    pub inline: bool,
    /// Bytes consumed from the input.
    pub raw_len: usize,
}

/// Finds CRLF (or a bare LF for inline input) within `max` bytes of `from`.
fn find_line(buf: &[u8], from: usize, max: usize) -> Result<Option<usize>, ProtoError> {
    let hay = buf.get(from..).unwrap_or(&[]);
    match hay.iter().position(|&b| b == b'\n') {
        Some(p) if p > max => Err(ProtoError::InlineTooBig),
        Some(p) => Ok(Some(from + p)),
        None if hay.len() > max => Err(ProtoError::InlineTooBig),
        None => Ok(None),
    }
}

/// Parses a decimal length the way the server does: optional `-`, digits only.
fn parse_len(s: &[u8]) -> Option<i64> {
    let (neg, digits) = match s.split_first() {
        Some((b'-', rest)) => (true, rest),
        _ => (false, s),
    };
    if digits.is_empty() || digits.len() > 18 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut n: i64 = 0;
    for d in digits {
        n = n.checked_mul(10)?.checked_add(i64::from(d - b'0'))?;
    }
    Some(if neg { -n } else { n })
}

/// Parses a RESP integer: optional sign, 1 to 19 digits, within `i64`.
fn parse_integer(s: &[u8]) -> Option<i64> {
    let digits = s
        .strip_prefix(b"-")
        .or_else(|| s.strip_prefix(b"+"))
        .unwrap_or(s);
    if digits.is_empty() || digits.len() > 19 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse().ok()
}

/// Parses one request with the given framing rules. `Ok(None)`: more input needed.
pub fn parse_request_with(
    buf: &[u8],
    limits: &Limits,
    wire: WireDialect,
) -> Result<Option<Request>, ProtoError> {
    match wire {
        WireDialect::Strict => parse_request(buf, limits),
        WireDialect::Redis => parse_redis(buf, limits),
    }
}

/// `strchr(s, c)` on a C string: the first `c` before any NUL byte.
fn find_c(buf: &[u8], from: usize, c: u8) -> Option<usize> {
    let hay = buf.get(from..)?;
    let p = hay.iter().position(|&b| b == c || b == 0)?;
    (hay.get(p) == Some(&c)).then_some(from + p)
}

/// Redis `string2ll`: optional `-`, no leading zero (but `0`), fewer than 21 characters.
fn string2ll(s: &[u8]) -> Option<i64> {
    if s.is_empty() || s.len() >= 21 {
        return None;
    }
    if s == b"0" {
        return Some(0);
    }
    let (neg, digits) = match s.split_first() {
        Some((b'-', rest)) => (true, rest),
        _ => (false, s),
    };
    match digits.first() {
        Some(b'1'..=b'9') => {}
        _ => return None,
    }
    let mut v: u64 = 0;
    for &d in digits {
        if !d.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(d - b'0'))?;
    }
    if neg {
        if v > i64::MAX.unsigned_abs() + 1 {
            return None;
        }
        Some(0i64.checked_sub_unsigned(v).unwrap_or(i64::MIN))
    } else {
        i64::try_from(v).ok()
    }
}

fn parse_redis(buf: &[u8], limits: &Limits) -> Result<Option<Request>, ProtoError> {
    let Some(&first) = buf.first() else {
        return Ok(None);
    };
    if first != b'*' {
        return parse_redis_inline(buf, limits);
    }
    let Some(cr) = find_c(buf, 0, b'\r') else {
        if buf.len() > limits.max_inline_len {
            return Err(ProtoError::MbulkCountTooBig);
        }
        return Ok(None);
    };
    if cr.saturating_add(2) > buf.len() {
        return Ok(None);
    }
    let n = string2ll(buf.get(1..cr).unwrap_or(&[]))
        .filter(|&n| usize::try_from(n).map_or(n <= 0, |u| u <= limits.max_multibulk_len))
        .ok_or(ProtoError::InvalidMultibulkLength)?;
    let mut pos = cr + 2;
    if n <= 0 {
        return Ok(Some(Request {
            args: Vec::new(),
            inline: false,
            raw_len: pos,
        }));
    }
    let n = usize::try_from(n).map_err(|_| ProtoError::InvalidMultibulkLength)?;
    let mut args = Vec::with_capacity(n.min(64));
    for _ in 0..n {
        let Some(cr) = find_c(buf, pos, b'\r') else {
            if buf.len().saturating_sub(pos) > limits.max_inline_len {
                return Err(ProtoError::BulkCountTooBig);
            }
            return Ok(None);
        };
        if cr.saturating_add(2) > buf.len() {
            return Ok(None);
        }
        let b = buf.get(pos).copied().unwrap_or(0);
        if b != b'$' {
            return Err(ProtoError::ExpectedDollar { got: b });
        }
        let len = string2ll(buf.get(pos + 1..cr).unwrap_or(&[]))
            .and_then(|l| usize::try_from(l).ok())
            .filter(|&l| l <= limits.max_bulk_len)
            .ok_or(ProtoError::InvalidBulkLength)?;
        let start = cr + 2;
        let end = start
            .checked_add(len)
            .ok_or(ProtoError::InvalidBulkLength)?;
        if end.saturating_add(2) > buf.len() {
            return Ok(None);
        }
        args.push(Bytes::copy_from_slice(buf.get(start..end).unwrap_or(&[])));
        pos = end + 2;
    }
    Ok(Some(Request {
        args,
        inline: false,
        raw_len: pos,
    }))
}

fn parse_redis_inline(buf: &[u8], limits: &Limits) -> Result<Option<Request>, ProtoError> {
    let Some(eol) = find_c(buf, 0, b'\n') else {
        if buf.len() > limits.max_inline_len {
            return Err(ProtoError::InlineTooBig);
        }
        return Ok(None);
    };
    let line = buf.get(..eol).unwrap_or(&[]);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let args = split_args(line)?;
    if args.len() > limits.max_multibulk_len {
        return Err(ProtoError::InvalidMultibulkLength);
    }
    Ok(Some(Request {
        args,
        inline: true,
        raw_len: eol + 1,
    }))
}

/// Parses one request from the start of `buf`. `Ok(None)`: more input needed.
///
/// Empty requests (`*0`, `*-1`, blank inline lines) are returned with no arguments so the
/// caller can skip them and still consume their bytes.
pub fn parse_request(buf: &[u8], limits: &Limits) -> Result<Option<Request>, ProtoError> {
    let Some(&first) = buf.first() else {
        return Ok(None);
    };
    if first != b'*' {
        return parse_inline(buf, limits);
    }
    let Some(eol) = find_line(buf, 1, limits.max_inline_len)? else {
        return Ok(None);
    };
    let header = buf.get(1..eol).unwrap_or(&[]);
    let header = header.strip_suffix(b"\r").unwrap_or(header);
    let n = parse_len(header).ok_or(ProtoError::InvalidMultibulkLength)?;
    let mut pos = eol + 1;
    if n <= 0 {
        return Ok(Some(Request {
            args: Vec::new(),
            inline: false,
            raw_len: pos,
        }));
    }
    let n = usize::try_from(n).map_err(|_| ProtoError::InvalidMultibulkLength)?;
    if n > limits.max_multibulk_len {
        return Err(ProtoError::InvalidMultibulkLength);
    }
    let mut args = Vec::with_capacity(n.min(64));
    for _ in 0..n {
        let Some(&b) = buf.get(pos) else {
            return Ok(None);
        };
        if b != b'$' {
            return Err(ProtoError::ExpectedDollar { got: b });
        }
        let Some(eol) = find_line(buf, pos + 1, limits.max_inline_len)? else {
            return Ok(None);
        };
        let h = buf.get(pos + 1..eol).unwrap_or(&[]);
        let h = h.strip_suffix(b"\r").unwrap_or(h);
        let len = parse_len(h)
            .and_then(|l| usize::try_from(l).ok())
            .filter(|&l| l <= limits.max_bulk_len)
            .ok_or(ProtoError::InvalidBulkLength)?;
        let start = eol + 1;
        let end = start
            .checked_add(len)
            .ok_or(ProtoError::InvalidBulkLength)?;
        let Some(term) = buf.get(end..end.saturating_add(2)) else {
            return Ok(None);
        };
        if term.len() < 2 {
            return Ok(None);
        }
        if term != b"\r\n" {
            return Err(ProtoError::BadTerminator);
        }
        args.push(Bytes::copy_from_slice(buf.get(start..end).unwrap_or(&[])));
        pos = end + 2;
    }
    Ok(Some(Request {
        args,
        inline: false,
        raw_len: pos,
    }))
}

fn parse_inline(buf: &[u8], limits: &Limits) -> Result<Option<Request>, ProtoError> {
    let Some(eol) = find_line(buf, 0, limits.max_inline_len)? else {
        return Ok(None);
    };
    let line = buf.get(..eol).unwrap_or(&[]);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let args = split_args(line)?;
    if args.len() > limits.max_multibulk_len {
        return Err(ProtoError::InvalidMultibulkLength);
    }
    Ok(Some(Request {
        args,
        inline: true,
        raw_len: eol + 1,
    }))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// C `isspace`.
fn c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// Splits an inline line into arguments: whitespace separated, with `"…"` (backslash escapes
/// `\n \r \t \b \a \\ \" \xHH`) and `'…'` (only `\'`) quoting. A closing quote must be followed
/// by whitespace or the end of the line.
pub fn split_args(line: &[u8]) -> Result<Vec<Bytes>, ProtoError> {
    let mut out = Vec::new();
    let mut i = 0;
    let n = line.len();
    loop {
        while i < n && line.get(i).is_some_and(|&b| c_space(b)) {
            i += 1;
        }
        if i >= n {
            return Ok(out);
        }
        let mut cur = Vec::new();
        let mut in_dq = false;
        let mut in_sq = false;
        loop {
            let Some(&c) = line.get(i) else {
                if in_dq || in_sq {
                    return Err(ProtoError::UnbalancedQuotes);
                }
                break;
            };
            if in_dq {
                if c == b'\\'
                    && line.get(i + 1) == Some(&b'x')
                    && let (Some(h), Some(l)) = (
                        line.get(i + 2).copied().and_then(hex_val),
                        line.get(i + 3).copied().and_then(hex_val),
                    )
                {
                    cur.push(h * 16 + l);
                    i += 4;
                    continue;
                }
                if c == b'\\' {
                    if let Some(&e) = line.get(i + 1) {
                        cur.push(match e {
                            b'n' => b'\n',
                            b'r' => b'\r',
                            b't' => b'\t',
                            b'b' => 0x08,
                            b'a' => 0x07,
                            other => other,
                        });
                        i += 2;
                        continue;
                    }
                    return Err(ProtoError::UnbalancedQuotes);
                }
                if c == b'"' {
                    if line.get(i + 1).is_some_and(|&b| !c_space(b)) {
                        return Err(ProtoError::UnbalancedQuotes);
                    }
                    i += 1;
                    break;
                }
                cur.push(c);
                i += 1;
            } else if in_sq {
                if c == b'\\' && line.get(i + 1) == Some(&b'\'') {
                    cur.push(b'\'');
                    i += 2;
                    continue;
                }
                if c == b'\'' {
                    if line.get(i + 1).is_some_and(|&b| !c_space(b)) {
                        return Err(ProtoError::UnbalancedQuotes);
                    }
                    i += 1;
                    break;
                }
                cur.push(c);
                i += 1;
            } else {
                match c {
                    b' ' | b'\n' | b'\r' | b'\t' | 0 => {
                        i += 1;
                        break;
                    }
                    b'"' => in_dq = true,
                    b'\'' => in_sq = true,
                    _ => cur.push(c),
                }
                i += 1;
            }
        }
        out.push(Bytes::from(cur));
    }
}

/// Parses any RESP2/RESP3 value (for clients, recorded data and tests).
/// Returns the value and the bytes consumed, or `Ok(None)` when more input is needed.
pub fn parse_value(buf: &[u8], limits: &Limits) -> Result<Option<(Value, usize)>, ProtoError> {
    value_at(buf, 0, limits, 0)
}

fn value_at(
    buf: &[u8],
    pos: usize,
    limits: &Limits,
    depth: usize,
) -> Result<Option<(Value, usize)>, ProtoError> {
    if depth > limits.max_depth {
        return Err(ProtoError::TooDeep);
    }
    let Some(&t) = buf.get(pos) else {
        return Ok(None);
    };
    let Some(eol) = find_line(buf, pos + 1, limits.max_inline_len)? else {
        return Ok(None);
    };
    let body = buf.get(pos + 1..eol).unwrap_or(&[]);
    let body = body.strip_suffix(b"\r").ok_or(ProtoError::Malformed)?;
    let next = eol + 1;
    let count = |body: &[u8]| -> Result<Option<usize>, ProtoError> {
        match parse_len(body) {
            Some(-1) => Ok(None),
            Some(n) => usize::try_from(n)
                .ok()
                .filter(|&n| n <= limits.max_multibulk_len)
                .map(Some)
                .ok_or(ProtoError::InvalidMultibulkLength),
            None => Err(ProtoError::InvalidMultibulkLength),
        }
    };
    let blob = |body: &[u8]| -> Result<Option<(Bytes, usize)>, ProtoError> {
        let len = parse_len(body)
            .and_then(|l| usize::try_from(l).ok())
            .filter(|&l| l <= limits.max_bulk_len)
            .ok_or(ProtoError::InvalidBulkLength)?;
        let end = next.checked_add(len).ok_or(ProtoError::InvalidBulkLength)?;
        match buf.get(end..end.saturating_add(2)) {
            Some(b"\r\n") => Ok(Some((
                Bytes::copy_from_slice(buf.get(next..end).unwrap_or(&[])),
                end + 2,
            ))),
            Some(t) if t.len() == 2 => Err(ProtoError::BadTerminator),
            _ => Ok(None),
        }
    };
    let text = || String::from_utf8_lossy(body).into_owned();
    let v = match t {
        b'+' => (Value::Simple(Bytes::copy_from_slice(body)), next),
        b'-' => (Value::Error(Bytes::copy_from_slice(body)), next),
        b':' => (
            Value::Integer(parse_integer(body).ok_or(ProtoError::Malformed)?),
            next,
        ),
        b'_' => (Value::Null, next),
        b'#' => match body {
            b"t" => (Value::Boolean(true), next),
            b"f" => (Value::Boolean(false), next),
            _ => return Err(ProtoError::Malformed),
        },
        b',' => (Value::Double(text()), next),
        b'(' => (Value::BigNumber(text()), next),
        b'$' if body == b"-1" => (Value::NullBulk, next),
        b'$' | b'!' | b'=' => {
            let Some((data, end)) = blob(body)? else {
                return Ok(None);
            };
            let v = match t {
                b'$' => Value::Bulk(data),
                b'!' => Value::BulkError(data),
                _ => {
                    let fmt: [u8; 3] = data
                        .get(..3)
                        .and_then(|f| f.try_into().ok())
                        .ok_or(ProtoError::Malformed)?;
                    if data.get(3) != Some(&b':') {
                        return Err(ProtoError::Malformed);
                    }
                    Value::Verbatim {
                        format: fmt,
                        text: data.slice(4..),
                    }
                }
            };
            (v, end)
        }
        b'*' | b'~' | b'>' | b'%' | b'|' => {
            let Some(n) = count(body)? else {
                if t == b'*' {
                    return Ok(Some((Value::NullArray, next)));
                }
                return Err(ProtoError::Malformed);
            };
            let pairs = matches!(t, b'%' | b'|');
            let items = if pairs { n.saturating_mul(2) } else { n };
            if items > limits.max_multibulk_len {
                return Err(ProtoError::InvalidMultibulkLength);
            }
            let mut vals = Vec::with_capacity(items.min(64));
            let mut p = next;
            for _ in 0..items {
                let Some((v, np)) = value_at(buf, p, limits, depth + 1)? else {
                    return Ok(None);
                };
                vals.push(v);
                p = np;
            }
            let v = match t {
                b'*' => Value::Array(vals),
                b'~' => Value::Set(vals),
                b'>' => Value::Push(vals),
                _ => {
                    let mut kv = Vec::with_capacity(n);
                    let mut it = vals.into_iter();
                    while let (Some(k), Some(v)) = (it.next(), it.next()) {
                        kv.push((k, v));
                    }
                    if t == b'%' {
                        Value::Map(kv)
                    } else {
                        Value::Attribute(kv)
                    }
                }
            };
            (v, p)
        }
        other => return Err(ProtoError::UnknownType { byte: other }),
    };
    Ok(Some(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lim() -> Limits {
        Limits {
            max_bulk_len: 1024,
            max_multibulk_len: 64,
            max_inline_len: 256,
            max_depth: 8,
        }
    }

    #[test]
    fn payload_len_is_never_more_than_the_encoding() {
        use proptest::prelude::*;
        let leaf = prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..20).prop_map(Value::bulk),
            "[a-z]{0,9}".prop_map(Value::simple),
            "[a-z]{0,9}".prop_map(Value::error),
            any::<i64>().prop_map(Value::Integer),
            "[a-z]{0,9}".prop_map(Value::Double),
            "[a-z]{0,9}".prop_map(|t| Value::Verbatim {
                format: *b"txt",
                text: Bytes::from(t),
            }),
            Just(Value::Null),
            Just(Value::NullBulk),
            Just(Value::NullArray),
            any::<bool>().prop_map(Value::Boolean),
        ];
        let value = leaf.prop_recursive(3, 40, 6, |v| {
            prop_oneof![
                proptest::collection::vec(v.clone(), 0..6).prop_map(Value::Array),
                proptest::collection::vec(v.clone(), 0..6).prop_map(Value::Set),
                proptest::collection::vec((v.clone(), v), 0..4).prop_map(Value::Map),
            ]
        });
        proptest!(|(v in value, proto in 2u8..=3)| {
            let len = v.payload_len();
            let wire = v.for_protocol(proto).to_bytes().len();
            prop_assert!(len <= wire, "{} > {}", len, wire);
        });
        // And it counts what is inside.
        let big = Value::bulk(vec![0u8; 1000]);
        let nested = Value::Map(vec![(Value::text("k"), Value::Array(vec![big; 50]))]);
        assert!(nested.payload_len() > 50_000);
    }

    #[test]
    fn multibulk_and_partial_input() {
        let full = b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n";
        for cut in 0..full.len() {
            assert_eq!(parse_request(&full[..cut], &lim()), Ok(None), "cut {cut}");
        }
        let r = parse_request(full, &lim()).unwrap().unwrap();
        assert_eq!(
            r.args,
            vec![Bytes::from_static(b"GET"), Bytes::from_static(b"k")]
        );
        assert_eq!(r.raw_len, full.len());
        assert!(!r.inline);
    }

    #[test]
    fn malformed_requests() {
        assert_eq!(
            parse_request(b"*x\r\n", &lim()),
            Err(ProtoError::InvalidMultibulkLength)
        );
        assert_eq!(
            parse_request(b"*65\r\n", &lim()),
            Err(ProtoError::InvalidMultibulkLength)
        );
        assert_eq!(
            parse_request(b"*1\r\n:1\r\n", &lim()),
            Err(ProtoError::ExpectedDollar { got: b':' })
        );
        assert_eq!(
            parse_request(b"*1\r\n$2000\r\n", &lim()),
            Err(ProtoError::InvalidBulkLength)
        );
        assert_eq!(
            parse_request(b"*1\r\n$1\r\nab\r\n", &lim()),
            Err(ProtoError::BadTerminator)
        );
        assert_eq!(
            parse_request(&[b'a'; 300], &lim()),
            Err(ProtoError::InlineTooBig)
        );
        assert_eq!(
            parse_request(b"*0\r\n", &lim())
                .unwrap()
                .unwrap()
                .args
                .len(),
            0
        );
    }

    #[test]
    fn inline_quoting() {
        let r = parse_request(b"set \"a b\\x41\\n\" 'it\\'s'\r\n", &lim())
            .unwrap()
            .unwrap();
        assert!(r.inline);
        assert_eq!(
            r.args,
            vec![
                Bytes::from_static(b"set"),
                Bytes::from_static(b"a bA\n"),
                Bytes::from_static(b"it's")
            ]
        );
        assert_eq!(
            parse_request(b"get \"abc\n", &lim()),
            Err(ProtoError::UnbalancedQuotes)
        );
        assert_eq!(
            parse_request(b"get \"a\"b\n", &lim()),
            Err(ProtoError::UnbalancedQuotes)
        );
        assert_eq!(
            parse_request(b"\r\n", &lim()).unwrap().unwrap().args.len(),
            0
        );
    }

    #[test]
    fn values_round_trip_and_downgrade() {
        let v = Value::Map(vec![
            (Value::text("a"), Value::Integer(-3)),
            (
                Value::text("b"),
                Value::Set(vec![
                    Value::Boolean(true),
                    Value::Null,
                    Value::Double("1.5".into()),
                ]),
            ),
            (
                Value::text("c"),
                Value::Verbatim {
                    format: *b"txt",
                    text: Bytes::from_static(b"hi"),
                },
            ),
        ]);
        let enc = v.to_bytes();
        assert_eq!(
            parse_value(&enc, &lim()).unwrap().unwrap(),
            (v.clone(), enc.len())
        );
        let v2 = v.for_protocol(2);
        assert_eq!(
            v2.to_bytes(),
            b"*6\r\n$1\r\na\r\n:-3\r\n$1\r\nb\r\n*3\r\n:1\r\n$-1\r\n$3\r\n1.5\r\n$1\r\nc\r\n$2\r\nhi\r\n".to_vec()
        );
        assert_eq!(Value::simple("a\r\nb").to_bytes(), b"+a  b\r\n".to_vec());
    }
}
