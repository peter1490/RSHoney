//! Bounded byte readers and writers. Every accessor is checked; none can panic on hostile input.

use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds between 1601-01-01 (FILETIME epoch) and 1970-01-01 (Unix epoch).
const FILETIME_UNIX_OFFSET_SECS: u64 = 11_644_473_600;

/// A cursor over a byte slice whose reads return `None` instead of panicking.
#[derive(Clone, Debug)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    pub(crate) fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }

    pub(crate) fn rest(&mut self) -> &'a [u8] {
        let s = self.buf.get(self.pos..).unwrap_or(&[]);
        self.pos = self.buf.len();
        s
    }

    /// Advances to the next multiple of `align` (relative to the start of the buffer).
    pub(crate) fn align(&mut self, align: usize) -> Option<()> {
        if align == 0 {
            return Some(());
        }
        let rem = self.pos % align;
        if rem == 0 {
            Some(())
        } else {
            self.skip(align - rem)
        }
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.take(1).and_then(|s| s.first().copied())
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let s = self.take(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(s);
        Some(a)
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        self.array::<2>().map(u16::from_le_bytes)
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.array::<4>().map(u32::from_le_bytes)
    }

    pub(crate) fn u64(&mut self) -> Option<u64> {
        self.array::<8>().map(u64::from_le_bytes)
    }
}

/// `buf[offset..offset + len]`, or `None` when out of range.
pub(crate) fn sub(buf: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    buf.get(offset..offset.checked_add(len)?)
}

/// Little-endian `u16` at `offset`.
pub(crate) fn le_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let s = sub(buf, offset, 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

/// Little-endian `u32` at `offset`.
pub(crate) fn le_u32(buf: &[u8], offset: usize) -> Option<u32> {
    let mut a = [0u8; 4];
    a.copy_from_slice(sub(buf, offset, 4)?);
    Some(u32::from_le_bytes(a))
}

/// Little-endian `u64` at `offset`.
pub(crate) fn le_u64(buf: &[u8], offset: usize) -> Option<u64> {
    let mut a = [0u8; 8];
    a.copy_from_slice(sub(buf, offset, 8)?);
    Some(u64::from_le_bytes(a))
}

/// Overwrites `buf[offset..offset+bytes.len()]` if it is in range; returns whether it was.
pub(crate) fn patch(buf: &mut [u8], offset: usize, bytes: &[u8]) -> bool {
    let Some(end) = offset.checked_add(bytes.len()) else {
        return false;
    };
    match buf.get_mut(offset..end) {
        Some(dst) => {
            dst.copy_from_slice(bytes);
            true
        }
        None => false,
    }
}

/// Small append helpers on a `Vec<u8>`.
pub(crate) trait Put {
    fn put_u8(&mut self, v: u8);
    fn put_u16(&mut self, v: u16);
    fn put_u32(&mut self, v: u32);
    fn put_u64(&mut self, v: u64);
    fn put_slice(&mut self, v: &[u8]);
    fn pad_to(&mut self, align: usize);
}

impl Put for Vec<u8> {
    fn put_u8(&mut self, v: u8) {
        self.push(v);
    }
    fn put_u16(&mut self, v: u16) {
        self.extend_from_slice(&v.to_le_bytes());
    }
    fn put_u32(&mut self, v: u32) {
        self.extend_from_slice(&v.to_le_bytes());
    }
    fn put_u64(&mut self, v: u64) {
        self.extend_from_slice(&v.to_le_bytes());
    }
    fn put_slice(&mut self, v: &[u8]) {
        self.extend_from_slice(v);
    }
    fn pad_to(&mut self, align: usize) {
        if align == 0 {
            return;
        }
        while !self.len().is_multiple_of(align) {
            self.push(0);
        }
    }
}

/// UTF-16LE encoding of `s`, without terminator.
pub(crate) fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// UTF-16LE encoding of `s` with a NUL terminator.
pub(crate) fn utf16le_z(s: &str) -> Vec<u8> {
    let mut v = utf16le(s);
    v.extend_from_slice(&[0, 0]);
    v
}

/// Lossy UTF-16LE decoding. A trailing odd byte is ignored.
pub(crate) fn from_utf16le(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Lossy UTF-16LE decoding that stops at the first NUL.
pub(crate) fn from_utf16le_z(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// Number of UTF-16 code units in `s`.
pub(crate) fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// FILETIME (100 ns intervals since 1601) for a Unix time in seconds.
pub fn filetime_from_unix(secs: u64) -> u64 {
    secs.saturating_add(FILETIME_UNIX_OFFSET_SECS)
        .saturating_mul(10_000_000)
}

/// FILETIME for a [`SystemTime`]; times before 1970 map to the Unix epoch.
pub fn filetime(t: SystemTime) -> u64 {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    filetime_from_unix(d.as_secs()).saturating_add(u64::from(d.subsec_nanos() / 100))
}

/// Applies a signed offset in seconds to a [`SystemTime`] without panicking.
pub(crate) fn offset_time(t: SystemTime, offset_secs: i64) -> SystemTime {
    let d = std::time::Duration::from_secs(offset_secs.unsigned_abs());
    if offset_secs >= 0 {
        t.checked_add(d).unwrap_or(t)
    } else {
        t.checked_sub(d).unwrap_or(UNIX_EPOCH)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_is_bounded() {
        let mut r = Reader::new(&[1, 2, 3]);
        assert_eq!(r.u16(), Some(0x0201));
        assert_eq!(r.u16(), None);
        assert_eq!(r.u8(), Some(3));
        assert_eq!(r.u8(), None);
        assert_eq!(sub(&[1, 2], usize::MAX, 2), None);
        assert_eq!(le_u64(&[1, 2, 3], 0), None);
    }

    #[test]
    fn utf16_round_trip() {
        let b = utf16le("Données");
        assert_eq!(from_utf16le(&b), "Données");
        assert_eq!(from_utf16le_z(&utf16le_z("ab")), "ab");
        assert_eq!(from_utf16le(&[0x41, 0, 0x42]), "A");
    }

    #[test]
    fn filetime_epoch() {
        assert_eq!(filetime_from_unix(0), 116_444_736_000_000_000);
        assert_eq!(filetime(UNIX_EPOCH), 116_444_736_000_000_000);
    }
}
