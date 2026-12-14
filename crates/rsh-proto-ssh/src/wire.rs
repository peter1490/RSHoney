//! SSH data-type encoding (RFC 4251 §5): a bounded, panic-free reader and a writer.
//!
//! Every read is checked against the remaining input; nothing here can panic on attacker
//! input. Strings are returned as raw byte slices so callers can preserve malformed input
//! losslessly.

use thiserror::Error;

/// Failure to decode an SSH data type.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum WireError {
    /// The input ended before the value did.
    #[error("truncated input")]
    Truncated,
    /// A name-list had more entries than the configured limit.
    #[error("name-list too long")]
    TooManyNames,
}

/// Cursor over an SSH-encoded buffer.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Starts reading at the beginning of `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes not consumed yet.
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Whether everything has been consumed.
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Reads `n` raw bytes.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(n).ok_or(WireError::Truncated)?;
        let out = self.buf.get(self.pos..end).ok_or(WireError::Truncated)?;
        self.pos = end;
        Ok(out)
    }

    /// Reads everything that is left.
    pub fn rest(&mut self) -> &'a [u8] {
        let out = self.buf.get(self.pos..).unwrap_or(&[]);
        self.pos = self.buf.len();
        out
    }

    /// Reads a `byte`.
    pub fn u8(&mut self) -> Result<u8, WireError> {
        self.bytes(1)
            .and_then(|b| b.first().copied().ok_or(WireError::Truncated))
    }

    /// Reads a `boolean` (any non-zero value is true, RFC 4251 §5).
    pub fn bool(&mut self) -> Result<bool, WireError> {
        Ok(self.u8()? != 0)
    }

    /// Reads a `uint32`.
    pub fn u32(&mut self) -> Result<u32, WireError> {
        let b = self.bytes(4)?;
        let arr: [u8; 4] = b.try_into().map_err(|_| WireError::Truncated)?;
        Ok(u32::from_be_bytes(arr))
    }

    /// Reads a `uint64`.
    pub fn u64(&mut self) -> Result<u64, WireError> {
        let b = self.bytes(8)?;
        let arr: [u8; 8] = b.try_into().map_err(|_| WireError::Truncated)?;
        Ok(u64::from_be_bytes(arr))
    }

    /// Reads a `string` (length-prefixed bytes).
    pub fn string(&mut self) -> Result<&'a [u8], WireError> {
        let len = self.u32()?;
        let len = usize::try_from(len).map_err(|_| WireError::Truncated)?;
        self.bytes(len)
    }

    /// Reads a `string` and converts it to text, replacing invalid UTF-8.
    pub fn string_lossy(&mut self) -> Result<String, WireError> {
        Ok(String::from_utf8_lossy(self.string()?).into_owned())
    }

    /// Reads an `mpint` and returns its two's-complement big-endian bytes as sent.
    pub fn mpint(&mut self) -> Result<&'a [u8], WireError> {
        self.string()
    }

    /// Reads a `name-list`. Entries are split on commas without further validation (names
    /// that are not valid UTF-8 are replaced lossily and will not match any algorithm).
    pub fn name_list(&mut self, max_names: usize) -> Result<Vec<String>, WireError> {
        let raw = self.string()?;
        split_name_list(raw, max_names)
    }
}

/// Splits a raw name-list. The empty string is the empty list.
pub fn split_name_list(raw: &[u8], max_names: usize) -> Result<Vec<String>, WireError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in raw.split(|b| *b == b',') {
        if out.len() >= max_names {
            return Err(WireError::TooManyNames);
        }
        out.push(String::from_utf8_lossy(part).into_owned());
    }
    Ok(out)
}

/// Builds SSH-encoded data.
#[derive(Clone, Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// An empty writer.
    pub fn new() -> Self {
        Self::default()
    }

    /// A writer whose first byte is the message number `msg`.
    pub fn message(msg: u8) -> Self {
        let mut w = Self::new();
        w.u8(msg);
        w
    }

    /// The bytes written so far.
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Consumes the writer.
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    /// Appends raw bytes.
    pub fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(b);
        self
    }

    /// Appends a `byte`.
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    /// Appends a `boolean`.
    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.u8(u8::from(v))
    }

    /// Appends a `uint32`.
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.raw(&v.to_be_bytes())
    }

    /// Appends a `uint64`.
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.raw(&v.to_be_bytes())
    }

    /// Appends a `string`. Lengths beyond `u32::MAX` are clamped (never produced here: all
    /// buffers are bounded far below that).
    pub fn string(&mut self, b: &[u8]) -> &mut Self {
        let len = u32::try_from(b.len()).unwrap_or(u32::MAX);
        self.u32(len);
        let take = usize::try_from(len).unwrap_or(0).min(b.len());
        self.raw(b.get(..take).unwrap_or(&[]))
    }

    /// Appends a text `string`.
    pub fn str(&mut self, s: &str) -> &mut Self {
        self.string(s.as_bytes())
    }

    /// Appends a `name-list`.
    pub fn name_list<S: AsRef<str>>(&mut self, names: &[S]) -> &mut Self {
        let joined = join_names(names);
        self.string(joined.as_bytes())
    }

    /// Appends an `mpint` from an unsigned big-endian magnitude.
    pub fn mpint_unsigned(&mut self, magnitude: &[u8]) -> &mut Self {
        let enc = mpint_bytes(magnitude);
        self.string(&enc)
    }
}

/// Joins names with commas.
pub fn join_names<S: AsRef<str>>(names: &[S]) -> String {
    let mut out = String::new();
    for (i, n) in names.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(n.as_ref());
    }
    out
}

/// Two's-complement body of an `mpint` for an unsigned magnitude: leading zeros stripped,
/// a zero byte prepended when the high bit is set.
pub fn mpint_bytes(magnitude: &[u8]) -> Vec<u8> {
    let start = magnitude
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(magnitude.len());
    let trimmed = magnitude.get(start..).unwrap_or(&[]);
    let mut out = Vec::with_capacity(trimmed.len().saturating_add(1));
    if trimmed.first().is_some_and(|b| b & 0x80 != 0) {
        out.push(0);
    }
    out.extend_from_slice(trimmed);
    out
}

/// Unsigned magnitude of a non-negative `mpint` body, or `None` if it is negative.
pub fn mpint_magnitude(body: &[u8]) -> Option<&[u8]> {
    if body.first().is_some_and(|b| b & 0x80 != 0) {
        return None;
    }
    let start = body.iter().position(|b| *b != 0).unwrap_or(body.len());
    body.get(start..)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_basic_types() {
        let mut w = Writer::new();
        w.u8(7)
            .bool(true)
            .u32(0xdead_beef)
            .u64(42)
            .str("hello")
            .name_list(&["a", "b,c"]);
        let v = w.into_vec();
        let mut r = Reader::new(&v);
        assert_eq!(r.u8(), Ok(7));
        assert_eq!(r.bool(), Ok(true));
        assert_eq!(r.u32(), Ok(0xdead_beef));
        assert_eq!(r.u64(), Ok(42));
        assert_eq!(r.string(), Ok(&b"hello"[..]));
        assert_eq!(
            r.name_list(16),
            Ok(vec!["a".to_owned(), "b".to_owned(), "c".to_owned()])
        );
        assert!(r.is_empty());
        assert_eq!(r.u8(), Err(WireError::Truncated));
    }

    #[test]
    fn truncated_string_is_an_error() {
        let mut r = Reader::new(&[0, 0, 0, 9, 1, 2]);
        assert_eq!(r.string(), Err(WireError::Truncated));
        let mut r = Reader::new(&[0xff, 0xff, 0xff, 0xff]);
        assert_eq!(r.string(), Err(WireError::Truncated));
    }

    #[test]
    fn mpint_encoding() {
        assert_eq!(mpint_bytes(&[0, 0, 0x7f]), vec![0x7f]);
        assert_eq!(mpint_bytes(&[0x80]), vec![0, 0x80]);
        assert_eq!(mpint_bytes(&[0, 0]), Vec::<u8>::new());
        assert_eq!(mpint_magnitude(&[0, 0x80]), Some(&[0x80][..]));
        assert_eq!(mpint_magnitude(&[0x80]), None);
    }

    #[test]
    fn name_list_limit() {
        assert_eq!(split_name_list(b"a,b,c", 2), Err(WireError::TooManyNames));
        assert_eq!(split_name_list(b"", 0), Ok(vec![]));
    }
}
