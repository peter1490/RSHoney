//! Bounds-checked cursor over attacker-controlled bytes, and the codec error types.
//!
//! Every parser in this crate reads through [`Reader`]: no indexing, no unchecked arithmetic,
//! every short read is a [`DecodeError`] rather than a panic.

use thiserror::Error;

/// A PDU or structure could not be decoded.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum DecodeError {
    /// The input ended before the structure did.
    #[error("truncated {context} at offset {offset}")]
    Truncated {
        /// What was being read.
        context: &'static str,
        /// Offset in the buffer being parsed.
        offset: usize,
    },
    /// The bytes are present but not acceptable.
    #[error("invalid {context} at offset {offset}: {detail}")]
    Invalid {
        /// What was being read.
        context: &'static str,
        /// Offset in the buffer being parsed.
        offset: usize,
        /// Human-readable reason.
        detail: String,
    },
}

/// A structure could not be encoded (a length does not fit its field).
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("cannot encode {0}: too long for its length field")]
pub struct EncodeError(pub &'static str);

/// Cursor over a byte slice. All reads are bounds-checked.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Starts reading `buf` at offset 0.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Current offset.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Bytes left.
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// True when nothing is left.
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// The unread bytes, without consuming them.
    pub fn rest(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }

    /// Consumes and returns the unread bytes.
    pub fn take_rest(&mut self) -> &'a [u8] {
        let rest = self.rest();
        self.pos = self.buf.len();
        rest
    }

    /// The next byte, without consuming it.
    pub fn peek_u8(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    /// An error of kind [`DecodeError::Invalid`] at the current offset.
    pub fn invalid(&self, context: &'static str, detail: impl Into<String>) -> DecodeError {
        DecodeError::Invalid {
            context,
            offset: self.pos,
            detail: detail.into(),
        }
    }

    fn truncated(&self, context: &'static str) -> DecodeError {
        DecodeError::Truncated {
            context,
            offset: self.pos,
        }
    }

    /// Consumes `n` bytes.
    pub fn take(&mut self, n: usize, context: &'static str) -> Result<&'a [u8], DecodeError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| self.truncated(context))?;
        let out = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| self.truncated(context))?;
        self.pos = end;
        Ok(out)
    }

    /// Skips `n` bytes.
    pub fn skip(&mut self, n: usize, context: &'static str) -> Result<(), DecodeError> {
        self.take(n, context).map(|_| ())
    }

    /// Consumes a fixed-size array.
    pub fn array<const N: usize>(&mut self, context: &'static str) -> Result<[u8; N], DecodeError> {
        let bytes = self.take(N, context)?;
        let mut out = [0u8; N];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    /// One byte.
    pub fn u8(&mut self, context: &'static str) -> Result<u8, DecodeError> {
        let [b] = self.array::<1>(context)?;
        Ok(b)
    }

    /// Little-endian `u16`.
    pub fn u16_le(&mut self, context: &'static str) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.array(context)?))
    }

    /// Big-endian `u16`.
    pub fn u16_be(&mut self, context: &'static str) -> Result<u16, DecodeError> {
        Ok(u16::from_be_bytes(self.array(context)?))
    }

    /// Little-endian `u32`.
    pub fn u32_le(&mut self, context: &'static str) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.array(context)?))
    }

    /// Big-endian `u32`.
    pub fn u32_be(&mut self, context: &'static str) -> Result<u32, DecodeError> {
        Ok(u32::from_be_bytes(self.array(context)?))
    }
}

/// Little-endian writers on a `Vec<u8>`.
pub(crate) trait PutExt {
    fn put_u8(&mut self, v: u8);
    fn put_u16_le(&mut self, v: u16);
    fn put_u32_le(&mut self, v: u32);
}

impl PutExt for Vec<u8> {
    fn put_u8(&mut self, v: u8) {
        self.push(v);
    }
    fn put_u16_le(&mut self, v: u16) {
        self.extend_from_slice(&v.to_le_bytes());
    }
    fn put_u32_le(&mut self, v: u32) {
        self.extend_from_slice(&v.to_le_bytes());
    }
}

/// Decodes UTF-16LE up to the first NUL code unit (or the end), replacing invalid sequences.
pub fn utf16le_lossy(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| {
            u16::from_le_bytes([
                c.first().copied().unwrap_or(0),
                c.get(1).copied().unwrap_or(0),
            ])
        })
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// Decodes UTF-16LE exactly (no NUL truncation); `None` if it is not valid UTF-16 or has an odd
/// length.
pub fn utf16le_strict(bytes: &[u8]) -> Option<String> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| {
            u16::from_le_bytes([
                c.first().copied().unwrap_or(0),
                c.get(1).copied().unwrap_or(0),
            ])
        })
        .collect();
    String::from_utf16(&units).ok()
}

/// Bytes up to the first NUL, decoded as UTF-8 with replacement.
pub fn ascii_lossy(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(bytes.get(..end).unwrap_or(&[])).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_are_bounds_checked() {
        let mut r = Reader::new(&[1, 2, 3]);
        assert_eq!(r.u16_le("x").unwrap(), 0x0201);
        assert!(r.u16_le("y").is_err());
        assert_eq!(r.u8("z").unwrap(), 3);
        assert!(r.is_empty());
        assert!(r.take(usize::MAX, "huge").is_err());
    }

    #[test]
    fn utf16_helpers() {
        assert_eq!(utf16le_lossy(&[0x41, 0, 0x42, 0, 0, 0, 0x43, 0]), "AB");
        assert_eq!(utf16le_strict(&[0x41, 0]).as_deref(), Some("A"));
        assert_eq!(utf16le_strict(&[0x41]), None);
        assert_eq!(utf16le_strict(&[0x00, 0xd8]), None);
        assert_eq!(ascii_lossy(b"abc\0def"), "abc");
    }
}
