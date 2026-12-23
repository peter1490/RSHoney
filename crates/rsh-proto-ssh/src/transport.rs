//! Binary packet protocol (RFC 4253 §6), sans I/O: incremental decoding from a byte buffer
//! and encoding into one, with sequence numbers, packet protection and compression.

use bytes::{Buf, BytesMut};
use rsh_base::Env;

use crate::cipher::{OpenError, Protection};
use crate::persona::PaddingFill;

/// Why an incoming packet was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecodeError {
    BadLength(u32),
    /// `padding_length` as received.
    BadPadding(u8),
    Mac,
    Compression,
}

/// A decoded packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Packet {
    pub seq: u32,
    pub payload: Vec<u8>,
    /// `padding_length` as received.
    pub padding: u8,
}

/// zlib state for one direction.
pub(crate) enum Zlib {
    Inflate(Box<flate2::Decompress>),
    Deflate(Box<flate2::Compress>),
}

/// Compression of one direction.
#[derive(Default)]
pub(crate) struct Compression {
    /// Negotiated but waiting for authentication (`zlib@openssh.com`).
    pub delayed: bool,
    /// Active stream.
    pub stream: Option<Zlib>,
}

impl Compression {
    /// Starts a new stream. RFC 4253 §6.2: the context is initialised after each key
    /// exchange, so a stream that is running is replaced, not continued.
    pub(crate) fn activate_inflate(&mut self) {
        self.delayed = false;
        self.stream = Some(Zlib::Inflate(Box::new(flate2::Decompress::new(true))));
    }

    /// The same for the outgoing direction.
    pub(crate) fn activate_deflate(&mut self) {
        self.delayed = false;
        self.stream = Some(Zlib::Deflate(Box::new(flate2::Compress::new(
            flate2::Compression::new(6),
            true,
        ))));
    }
}

/// Inflates one packet payload, producing at most `limit` bytes.
fn inflate(d: &mut flate2::Decompress, input: &[u8], limit: usize) -> Option<Vec<u8>> {
    if input.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::with_capacity(input.len().saturating_mul(2).min(limit));
    let mut consumed = 0usize;
    let mut buf = vec![0u8; 16_384];
    loop {
        let before_in = d.total_in();
        let before_out = d.total_out();
        let rest = input.get(consumed..)?;
        let status = d
            .decompress(rest, &mut buf, flate2::FlushDecompress::Sync)
            .ok()?;
        let used = usize::try_from(d.total_in().saturating_sub(before_in)).ok()?;
        let produced = usize::try_from(d.total_out().saturating_sub(before_out)).ok()?;
        consumed = consumed.saturating_add(used);
        out.extend_from_slice(buf.get(..produced)?);
        if out.len() > limit {
            return None;
        }
        if status == flate2::Status::StreamEnd {
            return None;
        }
        if consumed >= input.len() && produced < buf.len() {
            return Some(out);
        }
        if used == 0 && produced == 0 {
            return None;
        }
    }
}

/// Deflates one packet payload with a partial flush (as OpenSSH does).
fn deflate(c: &mut flate2::Compress, input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len().saturating_add(64));
    let mut consumed = 0usize;
    let mut buf = vec![0u8; 16_384];
    loop {
        let before_in = c.total_in();
        let before_out = c.total_out();
        let rest = input.get(consumed..)?;
        c.compress(rest, &mut buf, flate2::FlushCompress::Partial)
            .ok()?;
        let used = usize::try_from(c.total_in().saturating_sub(before_in)).ok()?;
        let produced = usize::try_from(c.total_out().saturating_sub(before_out)).ok()?;
        consumed = consumed.saturating_add(used);
        out.extend_from_slice(buf.get(..produced)?);
        if consumed >= input.len() && produced < buf.len() {
            return Some(out);
        }
        if used == 0 && produced == 0 {
            return None;
        }
    }
}

/// Incoming direction.
pub(crate) struct Decoder {
    pub seq: u32,
    protection: Protection,
    max_len: u32,
    /// Encrypt-and-MAC: packet length once the first block has been decrypted in place.
    pending_len: Option<u32>,
    pub compression: Compression,
    pub bytes: u64,
    pub packets: u64,
}

impl Decoder {
    pub(crate) fn new(max_len: u32) -> Self {
        Self {
            seq: 0,
            protection: Protection::Plain,
            max_len,
            pending_len: None,
            compression: Compression::default(),
            bytes: 0,
            packets: 0,
        }
    }

    /// Installs new keys (after NEWKEYS).
    pub(crate) fn set_protection(&mut self, p: Protection) {
        self.protection = p;
        self.pending_len = None;
    }

    fn check_length(&self, len: u32) -> Result<(), DecodeError> {
        let bs = self.protection.block_size();
        let aligned = if self.protection.length_excluded_from_padding() {
            usize::try_from(len).is_ok_and(|l| l.is_multiple_of(bs))
        } else {
            usize::try_from(len)
                .ok()
                .and_then(|l| l.checked_add(4))
                .is_some_and(|l| l % bs == 0)
        };
        if len < 5 || len > self.max_len || !aligned {
            return Err(DecodeError::BadLength(len));
        }
        Ok(())
    }

    /// Decodes one packet from the front of `buf`, or returns `Ok(None)` if more bytes are
    /// needed. After an error the stream is unusable.
    pub(crate) fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<Packet>, DecodeError> {
        let tag_len = self.protection.tag_len();
        let (len, first_done) = match self.pending_len {
            Some(len) => (len, self.protection.block_size()),
            None => {
                let Some(first4) = buf.get(..4) else {
                    return Ok(None);
                };
                let first4: [u8; 4] = first4.try_into().map_err(|_| DecodeError::BadLength(0))?;
                match self.protection.peek_length(self.seq, &first4) {
                    Some(len) => {
                        self.check_length(len)?;
                        (len, 0)
                    }
                    None => {
                        let bs = self.protection.block_size();
                        let Some(first) = buf.get_mut(..bs) else {
                            return Ok(None);
                        };
                        if !self.protection.open_first_block(first) {
                            return Err(DecodeError::BadLength(0));
                        }
                        let l4: [u8; 4] = first
                            .get(..4)
                            .and_then(|s| s.try_into().ok())
                            .ok_or(DecodeError::BadLength(0))?;
                        let len = u32::from_be_bytes(l4);
                        self.check_length(len)?;
                        self.pending_len = Some(len);
                        (len, bs)
                    }
                }
            }
        };
        let body_len = usize::try_from(len).map_err(|_| DecodeError::BadLength(len))?;
        let packet_end = body_len.checked_add(4).ok_or(DecodeError::BadLength(len))?;
        let total = packet_end
            .checked_add(tag_len)
            .ok_or(DecodeError::BadLength(len))?;
        if buf.len() < total {
            return Ok(None);
        }
        self.pending_len = None;
        let (packet, tag) = buf
            .get_mut(..total)
            .ok_or(DecodeError::BadLength(len))?
            .split_at_mut(packet_end);
        self.protection
            .open(self.seq, packet, first_done, tag)
            .map_err(|e| match e {
                OpenError::Mac => DecodeError::Mac,
                OpenError::Length => DecodeError::BadLength(len),
            })?;
        let pad_u8 = *packet.get(4).ok_or(DecodeError::BadPadding(0))?;
        let pad = usize::from(pad_u8);
        if pad < 4 || pad.checked_add(1).is_none_or(|p| p > body_len) {
            return Err(DecodeError::BadPadding(pad_u8));
        }
        let payload_end = packet_end.saturating_sub(pad);
        let payload = packet
            .get(5..payload_end)
            .ok_or(DecodeError::BadPadding(pad_u8))?
            .to_vec();
        buf.advance(total);
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(total).unwrap_or(u64::MAX));
        self.packets = self.packets.saturating_add(1);
        let payload = match &mut self.compression.stream {
            Some(Zlib::Inflate(d)) => {
                let limit = usize::try_from(self.max_len).unwrap_or(usize::MAX);
                inflate(d, &payload, limit).ok_or(DecodeError::Compression)?
            }
            _ => payload,
        };
        Ok(Some(Packet {
            seq,
            payload,
            padding: pad_u8,
        }))
    }
}

/// Outgoing direction.
pub(crate) struct Encoder {
    pub seq: u32,
    protection: Protection,
    pub compression: Compression,
    padding_fill: PaddingFill,
    extra_blocks: u8,
    pub bytes: u64,
    pub packets: u64,
}

impl Encoder {
    pub(crate) fn new(padding_fill: PaddingFill, extra_blocks: u8) -> Self {
        Self {
            seq: 0,
            protection: Protection::Plain,
            compression: Compression::default(),
            padding_fill,
            extra_blocks,
            bytes: 0,
            packets: 0,
        }
    }

    pub(crate) fn set_protection(&mut self, p: Protection) {
        self.protection = p;
    }

    /// Encodes `payload` as one packet appended to `out`.
    pub(crate) fn encode(
        &mut self,
        payload: &[u8],
        env: &dyn Env,
        out: &mut Vec<u8>,
    ) -> Option<()> {
        let compressed;
        let payload = match &mut self.compression.stream {
            Some(Zlib::Deflate(c)) => {
                compressed = deflate(c, payload)?;
                compressed.as_slice()
            }
            _ => payload,
        };
        let bs = self.protection.block_size();
        let aad = if self.protection.length_excluded_from_padding() {
            4
        } else {
            0
        };
        let unpadded = payload.len().checked_add(5)?;
        let mut pad = bs.checked_sub(unpadded.checked_sub(aad)? % bs)?;
        if pad < 4 {
            pad = pad.checked_add(bs)?;
        }
        let extra = usize::from(self.extra_blocks).checked_mul(bs)?;
        if pad.checked_add(extra)? <= 255 {
            pad = pad.checked_add(extra)?;
        }
        let pad_u8 = u8::try_from(pad).ok()?;
        let len = u32::try_from(unpadded.checked_add(pad)?.checked_sub(4)?).ok()?;
        let mut packet = Vec::with_capacity(unpadded.checked_add(pad)?.checked_add(16)?);
        packet.extend_from_slice(&len.to_be_bytes());
        packet.push(pad_u8);
        packet.extend_from_slice(payload);
        let mut padding = vec![0u8; pad];
        let encrypted = !matches!(self.protection, Protection::Plain);
        if encrypted || self.padding_fill == PaddingFill::Random {
            env.fill_random(&mut padding);
        }
        packet.extend_from_slice(&padding);
        let tag = self.protection.seal(self.seq, &mut packet)?;
        out.extend_from_slice(&packet);
        out.extend_from_slice(&tag);
        self.seq = self.seq.wrapping_add(1);
        let written = packet.len().saturating_add(tag.len());
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
        self.packets = self.packets.saturating_add(1);
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::Direction;
    use rsh_base::TestEnv;

    fn pair(cipher: &str, mac: &str) -> (Encoder, Decoder) {
        let mut e = Encoder::new(PaddingFill::Random, 0);
        let mut d = Decoder::new(35_000);
        let key = [5u8; 64];
        let iv = [6u8; 16];
        let mk = [7u8; 64];
        e.set_protection(
            Protection::new(cipher, mac, Direction::Seal, &key, &iv, &mk).expect("seal"),
        );
        d.set_protection(
            Protection::new(cipher, mac, Direction::Open, &key, &iv, &mk).expect("open"),
        );
        (e, d)
    }

    #[test]
    fn plain_round_trip_and_partial_input() {
        let env = TestEnv::default();
        let mut e = Encoder::new(PaddingFill::Zero, 0);
        let mut d = Decoder::new(35_000);
        let mut out = Vec::new();
        e.encode(b"\x14hello", &env, &mut out).expect("encode");
        e.encode(b"\x02", &env, &mut out).expect("encode");
        let mut buf = BytesMut::new();
        let mut got = Vec::new();
        for chunk in out.chunks(3) {
            buf.extend_from_slice(chunk);
            while let Some(p) = d.decode(&mut buf).expect("decode") {
                got.push((p.seq, p.payload));
            }
        }
        assert_eq!(got, vec![(0, b"\x14hello".to_vec()), (1, b"\x02".to_vec())]);
    }

    #[test]
    fn encrypted_round_trips_byte_by_byte() {
        let env = TestEnv::default();
        for c in crate::algorithms::CIPHER_IMPLEMENTED {
            let (mut e, mut d) = pair(c, "hmac-sha2-256");
            let mut out = Vec::new();
            for i in 0..4u8 {
                let payload = vec![94u8; usize::from(i) * 37 + 1];
                e.encode(&payload, &env, &mut out).expect("encode");
            }
            let mut buf = BytesMut::new();
            let mut got = Vec::new();
            for b in out {
                buf.extend_from_slice(&[b]);
                while let Some(p) = d.decode(&mut buf).expect(c) {
                    got.push(p.payload.len());
                }
            }
            assert_eq!(got, vec![1, 38, 75, 112], "{c}");
        }
    }

    /// RFC 4253 §6.2: each key exchange starts a new context, which a client that starts one
    /// too must be able to read.
    #[test]
    fn a_key_exchange_starts_a_new_compression_context() {
        let env = TestEnv::default();
        let mut e = Encoder::new(PaddingFill::Random, 0);
        let mut d = Decoder::new(35_000);
        for round in 0..3u8 {
            e.compression.activate_deflate();
            d.compression.activate_inflate();
            let mut fresh = Decoder::new(35_000);
            fresh.compression.activate_inflate();
            for i in 0..3u8 {
                let payload = [round, i].repeat(300);
                let mut out = Vec::new();
                e.encode(&payload, &env, &mut out).expect("encode");
                for reader in [&mut d, &mut fresh] {
                    let mut buf = BytesMut::from(&out[..]);
                    let got = reader.decode(&mut buf).expect("decode").expect("packet");
                    assert_eq!(got.payload, payload, "{round} {i}");
                }
            }
        }
    }

    /// A small packet may not inflate beyond the packet limit, by one byte or by a thousandfold.
    #[test]
    fn a_compressed_payload_is_held_to_the_packet_limit() {
        for (size, ok) in [(35_000, true), (35_001, false), (30_000_000, false)] {
            let mut e = Encoder::new(PaddingFill::Random, 0);
            let mut d = Decoder::new(35_000);
            e.compression.activate_deflate();
            d.compression.activate_inflate();
            let mut out = Vec::new();
            e.encode(&vec![0; size], &TestEnv::default(), &mut out)
                .expect("encode");
            assert!(out.len() < 35_000);
            let got = d.decode(&mut BytesMut::from(&out[..]));
            assert_eq!(got.is_ok(), ok, "{size}");
            assert!(ok || got == Err(DecodeError::Compression));
        }
    }

    #[test]
    fn compression_round_trip() {
        let env = TestEnv::default();
        let mut e = Encoder::new(PaddingFill::Random, 0);
        let mut d = Decoder::new(35_000);
        e.compression.activate_deflate();
        d.compression.activate_inflate();
        let mut out = Vec::new();
        let big = vec![b'a'; 20_000];
        e.encode(&big, &env, &mut out).expect("encode");
        e.encode(b"tail", &env, &mut out).expect("encode");
        let mut buf = BytesMut::from(&out[..]);
        assert_eq!(d.decode(&mut buf).expect("ok").expect("pkt").payload, big);
        assert_eq!(
            d.decode(&mut buf).expect("ok").expect("pkt").payload,
            b"tail"
        );
    }

    #[test]
    fn bad_length_is_rejected() {
        let mut d = Decoder::new(35_000);
        let mut buf = BytesMut::from(&[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0][..]);
        assert!(matches!(d.decode(&mut buf), Err(DecodeError::BadLength(_))));
        let mut d = Decoder::new(35_000);
        let mut buf = BytesMut::from(&[0, 0, 0, 12, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0][..]);
        assert_eq!(d.decode(&mut buf), Err(DecodeError::BadPadding(2)));
    }
}
