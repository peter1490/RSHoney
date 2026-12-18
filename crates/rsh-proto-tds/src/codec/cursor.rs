//! A bounds-checked reader over a byte slice.

/// A malformed or over-limit structure.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    /// The input ended before a field was complete.
    #[error("truncated: {needed} more bytes needed at offset {offset}")]
    Truncated {
        /// Where the field starts.
        offset: usize,
        /// Bytes the field needs.
        needed: usize,
    },
    /// A field holds a value the structure does not allow.
    #[error("invalid at offset {offset}: {what}")]
    Invalid {
        /// Where the field starts.
        offset: usize,
        /// What is wrong.
        what: String,
    },
    /// A configured limit was exceeded.
    #[error("limit exceeded: {0}")]
    Limit(String),
    /// A type or token the codec does not model.
    #[error("unsupported at offset {offset}: {what}")]
    Unsupported {
        /// Where the item starts.
        offset: usize,
        /// What it is.
        what: String,
    },
}

impl CodecError {
    pub(crate) fn invalid(offset: usize, what: impl Into<String>) -> Self {
        Self::Invalid {
            offset,
            what: what.into(),
        }
    }
}

/// Reads fields from a slice, never past its end.
#[derive(Clone, Debug)]
pub(crate) struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

macro_rules! read_int {
    ($name:ident, $t:ty, $from:ident) => {
        pub(crate) fn $name(&mut self) -> Result<$t, CodecError> {
            Ok(<$t>::$from(self.array()?))
        }
    };
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) fn at(buf: &'a [u8], pos: usize) -> Self {
        Self { buf, pos }
    }

    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub(crate) fn peek_u8(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let truncated = CodecError::Truncated {
            offset: self.pos,
            needed: n,
        };
        let end = self.pos.checked_add(n).ok_or_else(|| truncated.clone())?;
        let s = self.buf.get(self.pos..end).ok_or(truncated)?;
        self.pos = end;
        Ok(s)
    }

    pub(crate) fn rest(&mut self) -> &'a [u8] {
        let s = self.buf.get(self.pos..).unwrap_or(&[]);
        self.pos = self.buf.len();
        s
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let s = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.array::<1>()?[0])
    }

    read_int!(u16_le, u16, from_le_bytes);
    read_int!(u16_be, u16, from_be_bytes);
    read_int!(u32_le, u32, from_le_bytes);
    read_int!(u32_be, u32, from_be_bytes);
    read_int!(i32_le, i32, from_le_bytes);
    read_int!(u64_le, u64, from_le_bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_stops_at_end() {
        let mut c = Cursor::new(&[1, 2, 3, 4, 5]);
        assert_eq!(c.u8().ok(), Some(1));
        assert_eq!(c.u16_le().ok(), Some(0x0302));
        assert!(c.u32_le().is_err());
        assert_eq!(c.pos(), 3);
        assert_eq!(c.rest(), &[4, 5]);
        assert!(c.is_empty());
        assert!(c.take(usize::MAX).is_err());
    }
}
