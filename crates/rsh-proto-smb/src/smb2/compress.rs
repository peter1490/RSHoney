//! SMB 3.1.1 compressed messages: the compression transform header (MS-SMB2 2.2.42), the
//! MS-XCA decompressors (plain LZ77, LZ77+Huffman, LZNT1), LZ4 blocks (through `lz4_flex`) and
//! the `Pattern_V1` payload.
//!
//! Only decompression exists: replies are sent uncompressed, which the protocol allows.
//!
//! Everything here reads hostile input. Each decompressor is told the exact number of bytes the
//! result must have, never produces more, and works in time linear in the input and that size.

/// `CompressionAlgorithm` values (MS-SMB2 2.2.3.1.3).
pub(crate) mod algorithm {
    pub(crate) const NONE: u16 = 0;
    pub(crate) const LZNT1: u16 = 1;
    pub(crate) const LZ77: u16 = 2;
    pub(crate) const LZ77_HUFFMAN: u16 = 3;
    pub(crate) const PATTERN_V1: u16 = 4;
    pub(crate) const LZ4: u16 = 5;

    /// Whether this module can decompress the algorithm.
    pub(crate) fn supported(a: u16) -> bool {
        matches!(a, LZNT1 | LZ77 | LZ77_HUFFMAN | PATTERN_V1 | LZ4)
    }
}

/// `SMB2_COMPRESSION_FLAG_CHAINED`.
const FLAG_CHAINED: u16 = 0x0001;
/// Size of the unchained header, protocol identifier included.
const UNCHAINED_HEADER: usize = 16;
/// Size of `ProtocolId` and `OriginalCompressedSegmentSize` in the chained form.
const CHAINED_HEADER: usize = 8;
/// Size of a chained payload header without `OriginalPayloadSize`.
const PAYLOAD_HEADER: usize = 8;

/// Why a compressed message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum CompressError {
    #[error("truncated compression header")]
    Truncated,
    #[error("algorithm not negotiated")]
    Algorithm,
    #[error("declared size over the limit")]
    TooLarge,
    #[error("invalid compressed data")]
    Invalid,
    #[error("decompressed size differs from the declared size")]
    Size,
}

type Result<T> = std::result::Result<T, CompressError>;

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(s.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

/// The output of one decompression: `end` is the length `out` must reach and may not pass.
struct Output<'a> {
    out: &'a mut Vec<u8>,
    /// Matches may not reach back before this position.
    start: usize,
    end: usize,
}

impl Output<'_> {
    fn full(&self) -> bool {
        self.out.len() >= self.end
    }

    fn literal(&mut self, b: u8) -> Result<()> {
        if self.full() {
            return Err(CompressError::Size);
        }
        self.out.push(b);
        Ok(())
    }

    /// Copies `length` bytes from `distance` bytes back, one byte at a time in effect: a match
    /// may overlap the bytes it produces.
    fn matched(&mut self, distance: usize, length: usize) -> Result<()> {
        let from = self
            .out
            .len()
            .checked_sub(distance)
            .filter(|f| *f >= self.start && distance > 0)
            .ok_or(CompressError::Invalid)?;
        if length > self.end.saturating_sub(self.out.len()) {
            return Err(CompressError::Size);
        }
        let mut left = length;
        while left > 0 {
            // At most `distance` bytes exist behind the cursor at any step of the doubling copy.
            let take = left.min(self.out.len().saturating_sub(from));
            self.out.extend_from_within(from..from.saturating_add(take));
            left = left.saturating_sub(take);
        }
        Ok(())
    }
}

/// Plain LZ77 (MS-XCA 2.4). Appends exactly `size` bytes to `out`.
pub(crate) fn lz77(input: &[u8], out: &mut Vec<u8>, size: usize) -> Result<()> {
    let end = out.len().checked_add(size).ok_or(CompressError::TooLarge)?;
    let mut o = Output {
        start: out.len(),
        out,
        end,
    };
    let mut pos = 0usize;
    let mut flags = 0u32;
    let mut count = 0u32;
    // Position of the byte whose high half holds the next extra length, if one is pending.
    let mut half: Option<usize> = None;
    loop {
        if count == 0 {
            // A stream may end right after a full group of flags.
            if pos == input.len() && o.full() {
                break;
            }
            flags = u32_at(input, pos).ok_or(CompressError::Invalid)?;
            pos = pos.saturating_add(4);
            count = 32;
        }
        count = count.saturating_sub(1);
        if flags & (1u32 << count) == 0 {
            if pos == input.len() && o.full() {
                break;
            }
            let b = *input.get(pos).ok_or(CompressError::Invalid)?;
            pos = pos.saturating_add(1);
            o.literal(b)?;
            continue;
        }
        if pos == input.len() {
            break;
        }
        let word = u16_at(input, pos).ok_or(CompressError::Invalid)?;
        pos = pos.saturating_add(2);
        let mut length = usize::from(word & 7);
        let distance = usize::from(word >> 3).saturating_add(1);
        if length == 7 {
            length = match half.take() {
                Some(at) => usize::from(input.get(at).ok_or(CompressError::Invalid)? >> 4),
                None => {
                    let b = *input.get(pos).ok_or(CompressError::Invalid)?;
                    half = Some(pos);
                    pos = pos.saturating_add(1);
                    usize::from(b & 0x0F)
                }
            };
            if length == 15 {
                length = usize::from(*input.get(pos).ok_or(CompressError::Invalid)?);
                pos = pos.saturating_add(1);
                if length == 255 {
                    let mut long = u32::from(u16_at(input, pos).ok_or(CompressError::Invalid)?);
                    pos = pos.saturating_add(2);
                    if long == 0 {
                        long = u32_at(input, pos).ok_or(CompressError::Invalid)?;
                        pos = pos.saturating_add(4);
                    }
                    length = usize::try_from(long)
                        .ok()
                        .and_then(|l| l.checked_sub(15 + 7))
                        .ok_or(CompressError::Invalid)?;
                }
                length = length.saturating_add(15);
            }
            length = length.saturating_add(7);
        }
        o.matched(distance, length.saturating_add(3))?;
    }
    if o.out.len() == end {
        Ok(())
    } else {
        Err(CompressError::Size)
    }
}

/// Number of symbols of the LZ77+Huffman alphabet.
const SYMBOLS: usize = 512;
/// Longest Huffman code, in bits.
const MAX_BITS: u32 = 15;
/// Bytes of one block that the format compresses on its own.
const BLOCK: usize = 65_536;

/// Canonical Huffman decoding table of one block.
struct Table {
    /// Number of codes of each length.
    count: [u16; 16],
    /// Symbols ordered by code length, then by value.
    sorted: [u16; SYMBOLS],
}

impl Table {
    /// Builds the table from the 256 bytes of code lengths. The code must be complete, as the
    /// reference method requires (MS-XCA 2.2.4).
    fn new(lengths: &[u8]) -> Result<Table> {
        let length_of = |s: usize| -> u8 {
            let b = lengths.get(s / 2).copied().unwrap_or(0);
            if s.is_multiple_of(2) {
                b & 0x0F
            } else {
                b >> 4
            }
        };
        let mut count = [0u16; 16];
        for s in 0..SYMBOLS {
            if let Some(c) = count.get_mut(usize::from(length_of(s))) {
                *c = c.saturating_add(1);
            }
        }
        let mut used = 0u32;
        for (bits, n) in count.iter().enumerate().skip(1) {
            let weight = 1u32 << MAX_BITS.saturating_sub(u32::try_from(bits).unwrap_or(MAX_BITS));
            used = used.saturating_add(weight.saturating_mul(u32::from(*n)));
        }
        if used != 1 << MAX_BITS {
            return Err(CompressError::Invalid);
        }
        let mut next = [0usize; 16];
        let mut at = 0usize;
        for bits in 1..16 {
            if let Some(n) = next.get_mut(bits) {
                *n = at;
            }
            at = at.saturating_add(usize::from(count.get(bits).copied().unwrap_or(0)));
        }
        let mut sorted = [0u16; SYMBOLS];
        for s in 0..SYMBOLS {
            let bits = usize::from(length_of(s));
            if bits == 0 {
                continue;
            }
            let Some(n) = next.get_mut(bits) else {
                continue;
            };
            if let (Some(slot), Ok(sym)) = (sorted.get_mut(*n), u16::try_from(s)) {
                *slot = sym;
            }
            *n = n.saturating_add(1);
        }
        Ok(Table { count, sorted })
    }

    /// Decodes the code at the top of `bits`, returning the symbol and the code length.
    fn decode(&self, bits: u32) -> Result<(u16, u32)> {
        let mut code = 0u32;
        let mut first = 0u32;
        let mut index = 0u32;
        for len in 1..=MAX_BITS {
            code |= (bits >> (32 - len)) & 1;
            let n = u32::from(self.count.get(len as usize).copied().unwrap_or(0));
            if code.wrapping_sub(first) < n {
                let at = index.saturating_add(code.wrapping_sub(first));
                let sym = self
                    .sorted
                    .get(at as usize)
                    .copied()
                    .ok_or(CompressError::Invalid)?;
                return Ok((sym, len));
            }
            index = index.saturating_add(n);
            first = first.saturating_add(n) << 1;
            code <<= 1;
        }
        Err(CompressError::Invalid)
    }
}

/// The bit reader of one block: 16-bit words shifted into a 32-bit register, with the length
/// bytes of long matches read from the same position.
struct Bits<'a> {
    input: &'a [u8],
    pos: usize,
    next: u32,
    /// Valid bits of `next` beyond the first 16.
    extra: i32,
}

impl Bits<'_> {
    fn word(&mut self) -> Result<u32> {
        let w = u16_at(self.input, self.pos).ok_or(CompressError::Invalid)?;
        self.pos = self.pos.saturating_add(2);
        Ok(u32::from(w))
    }

    fn consume(&mut self, n: u32) -> Result<()> {
        self.next = self.next.checked_shl(n).unwrap_or(0);
        self.extra -= i32::try_from(n).unwrap_or(0);
        if self.extra < 0 {
            let w = self.word()?;
            self.next |= w.checked_shl(self.extra.unsigned_abs()).unwrap_or(0);
            self.extra += 16;
        }
        Ok(())
    }

    fn byte(&mut self) -> Result<u8> {
        let b = *self.input.get(self.pos).ok_or(CompressError::Invalid)?;
        self.pos = self.pos.saturating_add(1);
        Ok(b)
    }
}

/// LZ77+Huffman (MS-XCA 2.2). Appends exactly `size` bytes to `out`.
pub(crate) fn lz77_huffman(input: &[u8], out: &mut Vec<u8>, size: usize) -> Result<()> {
    let end = out.len().checked_add(size).ok_or(CompressError::TooLarge)?;
    let mut o = Output {
        start: out.len(),
        out,
        end,
    };
    let mut pos = 0usize;
    while !o.full() {
        let table_end = pos.checked_add(SYMBOLS / 2).ok_or(CompressError::Invalid)?;
        let table = Table::new(input.get(pos..table_end).ok_or(CompressError::Invalid)?)?;
        let mut bits = Bits {
            input,
            pos: table_end,
            next: 0,
            extra: 16,
        };
        bits.next = bits.word()? << 16;
        bits.next |= bits.word()?;
        // A match may run past the block boundary; the next block starts where it ends.
        let block_end = o.out.len().saturating_add(BLOCK);
        while o.out.len() < block_end && !o.full() {
            // Every code is one bit or longer and each symbol adds output, so this ends.
            let (symbol, len) = table.decode(bits.next)?;
            bits.consume(len)?;
            if symbol < 256 {
                o.literal(u8::try_from(symbol).unwrap_or(0))?;
                continue;
            }
            let symbol = symbol - 256;
            let mut length = usize::from(symbol % 16);
            let distance_bits = u32::from(symbol / 16);
            if length == 15 {
                length = usize::from(bits.byte()?);
                if length == 255 {
                    let mut long =
                        u32::from(u16_at(input, bits.pos).ok_or(CompressError::Invalid)?);
                    bits.pos = bits.pos.saturating_add(2);
                    if long == 0 {
                        long = u32_at(input, bits.pos).ok_or(CompressError::Invalid)?;
                        bits.pos = bits.pos.saturating_add(4);
                    }
                    length = usize::try_from(long)
                        .ok()
                        .and_then(|l| l.checked_sub(15))
                        .ok_or(CompressError::Invalid)?;
                }
                length = length.saturating_add(15);
            }
            let low = bits.next.checked_shr(32 - distance_bits).unwrap_or(0);
            let distance = (1usize << distance_bits).saturating_add(low as usize);
            bits.consume(distance_bits)?;
            o.matched(distance, length.saturating_add(3))?;
        }
        pos = bits.pos;
    }
    if o.out.len() == end {
        Ok(())
    } else {
        Err(CompressError::Size)
    }
}

/// Uncompressed bytes of one LZNT1 chunk.
const CHUNK: usize = 4096;

/// LZNT1 (MS-XCA 2.5). Appends exactly `size` bytes to `out`.
pub(crate) fn lznt1(input: &[u8], out: &mut Vec<u8>, size: usize) -> Result<()> {
    let end = out.len().checked_add(size).ok_or(CompressError::TooLarge)?;
    let mut pos = 0usize;
    while let Some(header) = u16_at(input, pos) {
        if header == 0 {
            break;
        }
        if header & 0x7000 != 0x3000 {
            return Err(CompressError::Invalid);
        }
        let body = pos.saturating_add(2);
        let next = body
            .saturating_add(usize::from(header & 0x0FFF))
            .saturating_add(1);
        let chunk = input.get(body..next).ok_or(CompressError::Invalid)?;
        pos = next;
        // A chunk stands for at most 4096 bytes and matches stay inside it.
        let mut o = Output {
            start: out.len(),
            end: end.min(out.len().saturating_add(CHUNK)),
            out: &mut *out,
        };
        if header & 0x8000 == 0 {
            for b in chunk {
                o.literal(*b)?;
            }
            continue;
        }
        let mut at = 0usize;
        while let Some(&flags) = chunk.get(at) {
            at = at.saturating_add(1);
            for bit in 0..8 {
                if at >= chunk.len() {
                    break;
                }
                if flags & (1 << bit) == 0 {
                    o.literal(*chunk.get(at).ok_or(CompressError::Invalid)?)?;
                    at = at.saturating_add(1);
                    continue;
                }
                let word = u16_at(chunk, at).ok_or(CompressError::Invalid)?;
                at = at.saturating_add(2);
                let written = o.out.len().saturating_sub(o.start);
                // The split of the word moves as the chunk fills (MS-XCA 2.5.1.4).
                let mut distance_bits = 4u32;
                while distance_bits < 12 && (1usize << distance_bits) < written {
                    distance_bits += 1;
                }
                let length_bits = 16 - distance_bits;
                let distance = usize::from(word >> length_bits).saturating_add(1);
                let length = usize::from(word & ((1u16 << length_bits) - 1)).saturating_add(3);
                o.matched(distance, length)?;
            }
        }
    }
    if out.len() == end {
        Ok(())
    } else {
        Err(CompressError::Size)
    }
}

/// One LZ4 block. Appends exactly `size` bytes to `out`, or nothing.
fn lz4(input: &[u8], out: &mut Vec<u8>, size: usize) -> Result<()> {
    let start = out.len();
    out.resize(start.saturating_add(size), 0);
    let room = out.get_mut(start..).unwrap_or_default();
    match lz4_flex::block::decompress_into(input, room) {
        Ok(n) if n == size => Ok(()),
        Ok(_) => {
            out.truncate(start);
            Err(CompressError::Size)
        }
        Err(_) => {
            out.truncate(start);
            Err(CompressError::Invalid)
        }
    }
}

fn block(a: u16, input: &[u8], out: &mut Vec<u8>, size: usize) -> Result<()> {
    match a {
        algorithm::LZNT1 => lznt1(input, out, size),
        algorithm::LZ77 => lz77(input, out, size),
        algorithm::LZ77_HUFFMAN => lz77_huffman(input, out, size),
        algorithm::LZ4 => lz4(input, out, size),
        _ => Err(CompressError::Algorithm),
    }
}

/// Restores the message inside a compression transform `message` (protocol identifier
/// included). `negotiated` are the algorithms of the connection, `chained` whether chaining was
/// negotiated, `max` the largest message that may result.
pub(crate) fn decompress(
    message: &[u8],
    negotiated: &[u16],
    chained: bool,
    max: usize,
) -> Result<Vec<u8>> {
    let allowed = |a: u16| algorithm::supported(a) && negotiated.contains(&a);
    let original = u32_at(message, 4).ok_or(CompressError::Truncated)? as usize;
    // Flags of the unchained header, and of the first payload header of a chain.
    let flags = u16_at(message, 10).ok_or(CompressError::Truncated)?;
    if flags & FLAG_CHAINED != 0 {
        if !chained {
            return Err(CompressError::Algorithm);
        }
        if original > max {
            return Err(CompressError::TooLarge);
        }
        return chain(message, original, allowed);
    }
    let a = u16_at(message, 8).ok_or(CompressError::Truncated)?;
    if !allowed(a) || a == algorithm::PATTERN_V1 {
        return Err(CompressError::Algorithm);
    }
    let offset = u32_at(message, 12).ok_or(CompressError::Truncated)? as usize;
    let total = original
        .checked_add(offset)
        .ok_or(CompressError::TooLarge)?;
    if total > max {
        return Err(CompressError::TooLarge);
    }
    let data = UNCHAINED_HEADER
        .checked_add(offset)
        .ok_or(CompressError::Truncated)?;
    let prefix = message
        .get(UNCHAINED_HEADER..data)
        .ok_or(CompressError::Truncated)?;
    let compressed = message.get(data..).ok_or(CompressError::Truncated)?;
    let mut out = Vec::new();
    out.extend_from_slice(prefix);
    block(a, compressed, &mut out, original)?;
    Ok(out)
}

/// MS-SMB2 3.1.5.3.
fn chain(message: &[u8], original: usize, allowed: impl Fn(u16) -> bool) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = CHAINED_HEADER;
    loop {
        let a = u16_at(message, pos).ok_or(CompressError::Truncated)?;
        let length =
            u32_at(message, pos.saturating_add(4)).ok_or(CompressError::Truncated)? as usize;
        let body = pos.saturating_add(PAYLOAD_HEADER);
        let next = body.checked_add(length).ok_or(CompressError::Truncated)?;
        let data = message.get(body..next).ok_or(CompressError::Truncated)?;
        let room = original.saturating_sub(out.len());
        match a {
            algorithm::NONE => {
                if data.len() > room {
                    return Err(CompressError::Size);
                }
                out.extend_from_slice(data);
            }
            _ if !allowed(a) => return Err(CompressError::Algorithm),
            algorithm::PATTERN_V1 => {
                let byte = *data.first().ok_or(CompressError::Invalid)?;
                let n = u32_at(data, 4).ok_or(CompressError::Invalid)? as usize;
                if n > room {
                    return Err(CompressError::Size);
                }
                out.resize(out.len().saturating_add(n), byte);
            }
            _ => {
                let size = u32_at(data, 0).ok_or(CompressError::Invalid)? as usize;
                if size > room {
                    return Err(CompressError::Size);
                }
                block(a, data.get(4..).unwrap_or_default(), &mut out, size)?;
            }
        }
        pos = next;
        // Another header follows only if more than a header's worth of bytes is left.
        if message.len().saturating_sub(pos) <= PAYLOAD_HEADER {
            break;
        }
    }
    if out.len() == original {
        Ok(out)
    } else {
        Err(CompressError::Size)
    }
}

#[cfg(test)]
mod tests;
