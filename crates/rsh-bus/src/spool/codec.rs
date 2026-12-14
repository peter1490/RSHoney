//! On-disk record format of the spool journal.
//!
//! ```text
//! segment  := header record*
//! header   := "RSHSPOOL" version:u32le(=1) reserved:u32le(=0)              16 bytes
//! record   := magic:u32le(="RSB1") body_len:u32le crc:u32le body           12 + body_len
//!             crc = CRC-32/IEEE over body_len (4 bytes, LE) then body
//! body     := version:u8(=1) enqueued_unix_ms:u64le
//!             subject_len:u16le subject
//!             header_count:u16le (name_len:u16le name value_len:u32le value)*
//!             payload_len:u32le payload
//! ```
//!
//! The reader stops at the first record that is short, has a bad magic, an oversized length,
//! a checksum mismatch or a malformed body. Everything before it is the valid prefix. A torn
//! final write therefore costs at most the record being written.

use bytes::Bytes;

use crate::error::BusError;
use crate::message::{Headers, OutboundMessage};

/// First bytes of every segment file.
pub const SEGMENT_MAGIC: &[u8; 8] = b"RSHSPOOL";
/// Format version written in segment headers and record bodies.
pub const FORMAT_VERSION: u32 = 1;
/// Size of a segment header.
pub const SEGMENT_HEADER_LEN: usize = 16;
/// Magic number at the start of every record ("RSB1").
pub const RECORD_MAGIC: u32 = u32::from_le_bytes(*b"RSB1");
/// Size of a record header.
pub const RECORD_HEADER_LEN: usize = 12;

/// A spooled message and when it was accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpoolRecord {
    /// Wall-clock time the message was accepted, in milliseconds since the Unix epoch.
    pub enqueued_unix_ms: u64,
    /// The message.
    pub message: OutboundMessage,
}

/// Why the reader stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// The input ended exactly after a record.
    Clean,
    /// The segment header is missing or wrong.
    BadSegmentHeader,
    /// The input ended inside a record header or body (torn write).
    Truncated,
    /// A record does not start with the record magic.
    BadMagic,
    /// A record's declared length exceeds the configured maximum.
    TooLarge,
    /// A record's checksum does not match.
    Checksum,
    /// A record's body is not well formed.
    Malformed,
}

impl StopReason {
    /// Whether the stop is what an interrupted append leaves behind (as opposed to damage in
    /// the middle of a segment).
    pub fn is_torn_tail(self) -> bool {
        matches!(self, StopReason::Truncated)
    }
}

/// A record found by [`parse_segment`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRecord {
    /// Offset of the record header in the segment.
    pub offset: u64,
    /// Length of header plus body.
    pub len: u64,
    /// The record.
    pub record: SpoolRecord,
}

/// Result of reading a segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedSegment {
    /// Records of the valid prefix, in order.
    pub records: Vec<ParsedRecord>,
    /// Length of the valid prefix (segment header included).
    pub valid_len: u64,
    /// Why reading stopped.
    pub stop: StopReason,
}

/// Bytes of a segment header.
pub fn segment_header() -> [u8; SEGMENT_HEADER_LEN] {
    let mut h = [0u8; SEGMENT_HEADER_LEN];
    h[..8].copy_from_slice(SEGMENT_MAGIC);
    h[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    h
}

fn checksum(len_le: [u8; 4], body: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(&len_le);
    h.update(body);
    h.finalize()
}

fn put_len16(out: &mut Vec<u8>, n: usize, what: &str) -> Result<(), BusError> {
    let v = u16::try_from(n).map_err(|_| BusError::Spool(format!("{what} too long")))?;
    out.extend_from_slice(&v.to_le_bytes());
    Ok(())
}

fn put_len32(out: &mut Vec<u8>, n: usize, what: &str) -> Result<(), BusError> {
    let v = u32::try_from(n).map_err(|_| BusError::Spool(format!("{what} too long")))?;
    out.extend_from_slice(&v.to_le_bytes());
    Ok(())
}

/// Encodes one record (header and body).
pub fn encode_record(rec: &SpoolRecord) -> Result<Vec<u8>, BusError> {
    let m = &rec.message;
    let mut body = Vec::with_capacity(m.encoded_len().saturating_add(64));
    body.push(1u8);
    body.extend_from_slice(&rec.enqueued_unix_ms.to_le_bytes());
    put_len16(&mut body, m.subject.len(), "subject")?;
    body.extend_from_slice(m.subject.as_bytes());
    put_len16(&mut body, m.headers.len(), "header count")?;
    for (name, value) in m.headers.iter() {
        put_len16(&mut body, name.len(), "header name")?;
        body.extend_from_slice(name.as_bytes());
        put_len32(&mut body, value.len(), "header value")?;
        body.extend_from_slice(value.as_bytes());
    }
    put_len32(&mut body, m.payload.len(), "payload")?;
    body.extend_from_slice(&m.payload);
    let len = u32::try_from(body.len()).map_err(|_| BusError::Spool("record too long".into()))?;
    let len_le = len.to_le_bytes();
    let mut out = Vec::with_capacity(body.len().saturating_add(RECORD_HEADER_LEN));
    out.extend_from_slice(&RECORD_MAGIC.to_le_bytes());
    out.extend_from_slice(&len_le);
    out.extend_from_slice(&checksum(len_le, &body).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).and_then(|s| s.first().copied())
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2)
            .and_then(|s| <[u8; 2]>::try_from(s).ok())
            .map(u16::from_le_bytes)
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
            .map(u32::from_le_bytes)
    }
    fn u64(&mut self) -> Option<u64> {
        self.take(8)
            .and_then(|s| <[u8; 8]>::try_from(s).ok())
            .map(u64::from_le_bytes)
    }
    fn string(&mut self, n: usize) -> Option<String> {
        self.take(n)
            .and_then(|s| std::str::from_utf8(s).ok())
            .map(str::to_owned)
    }
}

/// Decodes a record body.
pub fn decode_body(body: &[u8]) -> Option<SpoolRecord> {
    let mut r = Reader { buf: body, pos: 0 };
    if r.u8()? != 1 {
        return None;
    }
    let enqueued_unix_ms = r.u64()?;
    let n = usize::from(r.u16()?);
    let subject = r.string(n)?;
    let count = r.u16()?;
    let mut headers = Headers::new();
    for _ in 0..count {
        let n = usize::from(r.u16()?);
        let name = r.string(n)?;
        let n = usize::try_from(r.u32()?).ok()?;
        let value = r.string(n)?;
        headers.append(name, value);
    }
    let n = usize::try_from(r.u32()?).ok()?;
    let payload = Bytes::copy_from_slice(r.take(n)?);
    if r.pos != body.len() {
        return None;
    }
    Some(SpoolRecord {
        enqueued_unix_ms,
        message: OutboundMessage {
            subject,
            headers,
            payload,
        },
    })
}

/// Outcome of reading one record at the start of `buf`.
pub enum RecordRead {
    /// A record and its total length.
    Record(SpoolRecord, usize),
    /// Reading stopped.
    Stop(StopReason),
}

/// Reads one record at the start of `buf`; `max_body` bounds the declared body length.
pub fn read_record(buf: &[u8], max_body: usize) -> RecordRead {
    if buf.is_empty() {
        return RecordRead::Stop(StopReason::Clean);
    }
    let Some(head) = buf.get(..RECORD_HEADER_LEN) else {
        return RecordRead::Stop(StopReason::Truncated);
    };
    let word = |i: usize| -> u32 {
        head.get(i..i.saturating_add(4))
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
            .map_or(0, u32::from_le_bytes)
    };
    if word(0) != RECORD_MAGIC {
        return RecordRead::Stop(StopReason::BadMagic);
    }
    let len = word(4);
    let crc = word(8);
    let Ok(len_usize) = usize::try_from(len) else {
        return RecordRead::Stop(StopReason::TooLarge);
    };
    if len_usize > max_body {
        return RecordRead::Stop(StopReason::TooLarge);
    }
    let Some(total) = RECORD_HEADER_LEN.checked_add(len_usize) else {
        return RecordRead::Stop(StopReason::TooLarge);
    };
    let Some(body) = buf.get(RECORD_HEADER_LEN..total) else {
        return RecordRead::Stop(StopReason::Truncated);
    };
    if checksum(len.to_le_bytes(), body) != crc {
        return RecordRead::Stop(StopReason::Checksum);
    }
    match decode_body(body) {
        Some(rec) => RecordRead::Record(rec, total),
        None => RecordRead::Stop(StopReason::Malformed),
    }
}

/// Reads a whole segment (header and records) from `buf` and returns its valid prefix.
/// Never panics, whatever the input.
pub fn parse_segment(buf: &[u8], max_body: usize) -> ParsedSegment {
    let header_ok = buf.get(..SEGMENT_HEADER_LEN).is_some_and(|h| {
        h.get(..8) == Some(SEGMENT_MAGIC.as_slice())
            && h.get(8..12) == Some(FORMAT_VERSION.to_le_bytes().as_slice())
    });
    if !header_ok {
        return ParsedSegment {
            records: Vec::new(),
            valid_len: 0,
            stop: if buf.len() < SEGMENT_HEADER_LEN
                && SEGMENT_MAGIC.starts_with(buf.get(..buf.len().min(8)).unwrap_or_default())
            {
                StopReason::Truncated
            } else {
                StopReason::BadSegmentHeader
            },
        };
    }
    let mut pos = SEGMENT_HEADER_LEN;
    let mut records = Vec::new();
    loop {
        let rest = buf.get(pos..).unwrap_or_default();
        match read_record(rest, max_body) {
            RecordRead::Record(record, len) => {
                records.push(ParsedRecord {
                    offset: pos as u64,
                    len: len as u64,
                    record,
                });
                pos = pos.saturating_add(len);
            }
            RecordRead::Stop(stop) => {
                return ParsedSegment {
                    records,
                    valid_len: pos as u64,
                    stop,
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(i: u64) -> SpoolRecord {
        SpoolRecord {
            enqueued_unix_ms: 1_700_000_000_000 + i,
            message: OutboundMessage::new(format!("rsh.ev.{i}"), vec![i as u8; 10])
                .idempotency_key(format!("k{i}"))
                .content_type("application/json"),
        }
    }

    fn segment(n: u64) -> Vec<u8> {
        let mut buf = segment_header().to_vec();
        for i in 0..n {
            buf.extend(encode_record(&rec(i)).expect("encode"));
        }
        buf
    }

    #[test]
    fn round_trip() {
        let buf = segment(3);
        let p = parse_segment(&buf, 1 << 20);
        assert_eq!(p.stop, StopReason::Clean);
        assert_eq!(p.valid_len, buf.len() as u64);
        assert_eq!(p.records.len(), 3);
        assert_eq!(p.records[2].record, rec(2));
    }

    #[test]
    fn torn_tail() {
        let buf = segment(3);
        let full = parse_segment(&buf, 1 << 20);
        for cut in 1..20 {
            let p = parse_segment(&buf[..buf.len() - cut], 1 << 20);
            assert_eq!(p.records.len(), 2);
            assert_eq!(p.stop, StopReason::Truncated);
            assert_eq!(p.valid_len, full.records[2].offset);
        }
    }

    #[test]
    fn corruption_and_limits() {
        let mut buf = segment(3);
        let off = parse_segment(&buf, 1 << 20).records[1].offset as usize;
        buf[off + 20] ^= 0x40;
        let p = parse_segment(&buf, 1 << 20);
        assert_eq!(p.records.len(), 1);
        assert_eq!(p.stop, StopReason::Checksum);
        let buf = segment(1);
        assert_eq!(parse_segment(&buf, 4).stop, StopReason::TooLarge);
        assert_eq!(
            parse_segment(b"garbage!garbage!", 100).stop,
            StopReason::BadSegmentHeader
        );
        assert_eq!(parse_segment(b"RSHS", 100).stop, StopReason::Truncated);
    }
}
