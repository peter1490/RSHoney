//! Bounded, panic-free reading and writing of TLS presentation-language structures.
//!
//! [`Reader`] never indexes out of bounds: every accessor returns `None` when the input is too
//! short. [`Writer`] records length-prefix overflows instead of truncating or panicking; the
//! caller checks [`Writer::finish`].

/// A cursor over untrusted bytes.
#[derive(Clone, Debug)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Consumes `n` bytes.
    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.take(1).and_then(|b| b.first().copied())
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([*b.first()?, *b.get(1)?]))
    }

    pub(crate) fn u24(&mut self) -> Option<u32> {
        let b = self.take(3)?;
        Some(u32::from_be_bytes([0, *b.first()?, *b.get(1)?, *b.get(2)?]))
    }

    /// A vector with a one-byte length prefix.
    pub(crate) fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(usize::from(n))
    }

    /// A vector with a two-byte length prefix.
    pub(crate) fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }

    /// A vector with a three-byte length prefix.
    pub(crate) fn vec24(&mut self) -> Option<&'a [u8]> {
        let n = self.u24()?;
        self.take(usize::try_from(n).ok()?)
    }
}

/// Parses a list of big-endian `u16` values (odd lengths are rejected).
pub(crate) fn u16_list(bytes: &[u8]) -> Option<Vec<u16>> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    Some(
        bytes
            .chunks_exact(2)
            .map(|c| {
                u16::from_be_bytes([
                    c.first().copied().unwrap_or(0),
                    c.get(1).copied().unwrap_or(0),
                ])
            })
            .collect(),
    )
}

/// An append-only output buffer with nested length prefixes.
#[derive(Debug, Default)]
pub(crate) struct Writer {
    buf: Vec<u8>,
    overflow: bool,
}

/// A length prefix did not fit its field. Always a persona or identity configuration problem
/// (output is built from local data only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Overflow;

impl Writer {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    pub(crate) fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub(crate) fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub(crate) fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(b);
        self
    }

    fn prefixed(&mut self, width: usize, f: impl FnOnce(&mut Self)) -> &mut Self {
        let start = self.buf.len();
        self.buf.extend(std::iter::repeat_n(0u8, width));
        f(self);
        let len = self.buf.len().saturating_sub(start).saturating_sub(width);
        let max = match width {
            1 => 0xff,
            2 => 0xffff,
            _ => 0x00ff_ffff,
        };
        if len > max {
            self.overflow = true;
            return self;
        }
        let be = (len as u64).to_be_bytes();
        let src = be.get(8usize.saturating_sub(width)..).unwrap_or(&[]);
        if let Some(dst) = self.buf.get_mut(start..start.saturating_add(width)) {
            if dst.len() == src.len() {
                dst.copy_from_slice(src);
            } else {
                self.overflow = true;
            }
        }
        self
    }

    /// Writes `f`'s output behind a one-byte length.
    pub(crate) fn vec8(&mut self, f: impl FnOnce(&mut Self)) -> &mut Self {
        self.prefixed(1, f)
    }

    /// Writes `f`'s output behind a two-byte length.
    pub(crate) fn vec16(&mut self, f: impl FnOnce(&mut Self)) -> &mut Self {
        self.prefixed(2, f)
    }

    /// Writes `f`'s output behind a three-byte length.
    pub(crate) fn vec24(&mut self, f: impl FnOnce(&mut Self)) -> &mut Self {
        self.prefixed(3, f)
    }

    pub(crate) fn finish(self) -> Result<Vec<u8>, Overflow> {
        if self.overflow {
            Err(Overflow)
        } else {
            Ok(self.buf)
        }
    }
}

/// Wraps a handshake body in its four-byte header.
pub(crate) fn handshake_message(msg_type: u8, body: &[u8]) -> Result<Vec<u8>, Overflow> {
    let mut w = Writer::new();
    w.u8(msg_type).vec24(|w| {
        w.bytes(body);
    });
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_is_bounded() {
        let mut r = Reader::new(&[0, 3, 1, 2]);
        assert_eq!(r.vec16(), None);
        let mut r = Reader::new(&[0, 2, 1, 2, 9]);
        assert_eq!(r.vec16(), Some(&[1u8, 2][..]));
        assert_eq!(r.u8(), Some(9));
        assert_eq!(r.u8(), None);
        assert_eq!(r.u24(), None);
    }

    #[test]
    fn writer_nests_and_detects_overflow() {
        let mut w = Writer::new();
        w.u8(1).vec16(|w| {
            w.vec8(|w| {
                w.bytes(&[7, 8]);
            });
        });
        assert_eq!(w.finish(), Ok(vec![1, 0, 3, 2, 7, 8]));
        let mut w = Writer::new();
        w.vec8(|w| {
            w.bytes(&[0u8; 300]);
        });
        assert_eq!(w.finish(), Err(Overflow));
    }

    #[test]
    fn u16_list_rejects_odd() {
        assert_eq!(u16_list(&[0, 1, 0]), None);
        assert_eq!(u16_list(&[0, 1, 0xc0, 0x2f]), Some(vec![1, 0xc02f]));
    }
}
