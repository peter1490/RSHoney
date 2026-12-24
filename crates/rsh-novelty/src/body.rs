//! Bounded decoding of HTTP request bodies before scanning: chunked re-assembly, then gzip
//! and deflate content codings.
//!
//! Markers inside a compressed or chunked body would otherwise be invisible to the
//! extractors (or split across chunk boundaries). [`decode_body`] undoes the codings a request
//! declares, under the caps of [`BodyMarkers`], and returns a [`View`] whose every byte
//! remembers a raw offset, so evidence found in the decoded body still points into the
//! original request:
//!
//! * de-chunked bytes map one to one to the raw bytes they were copied from;
//! * inflated bytes map *proportionally* onto the compressed bytes that produced them
//!   (DEFLATE has no byte-level correspondence): evidence in an inflated body points at the
//!   matching region of the compressed data, never outside the body.
//!
//! The decoder never fails. Malformed framing or corrupt compressed data keeps what was
//! decoded before the error and sets [`DecodedBody::malformed`]; a cap sets
//! [`DecodedBody::truncated`]. What a stage did not account for (bytes after the end of a
//! stream, a corrupt stream, whatever follows broken framing) is kept as it was sent in
//! [`DecodedBody::unread`], so that nothing is hidden from the extractors by a coding that
//! does not cover it. Time and memory are linear in the body plus `max_output` per
//! stage, and at most `max_codings` content codings are undone, so a nested "zip bomb" stops
//! at the cap.

use std::io::Read;
use std::ops::Range;

use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc};
use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};
use serde::{Deserialize, Serialize};

use crate::decode::View;
use crate::descriptor::{BodyMarkers, HeaderMarkers};
use crate::http::HttpView;

/// One coding undone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyCoding {
    /// `Transfer-Encoding: chunked` framing removed.
    Chunked,
    /// gzip (RFC 1952) inflated.
    Gzip,
    /// zlib-wrapped DEFLATE (`deflate`, RFC 1950) inflated.
    Deflate,
    /// Raw DEFLATE sent as `deflate` (a common deviation) inflated.
    RawDeflate,
    /// gzip found by its magic bytes, with no coding declared.
    SniffedGzip,
    /// Brotli (`br`, RFC 7932) decoded.
    Brotli,
    /// Zstandard (RFC 8878) decoded.
    Zstd,
}

impl BodyCoding {
    /// Snake-case name.
    pub fn name(self) -> &'static str {
        match self {
            BodyCoding::Chunked => "chunked",
            BodyCoding::Gzip => "gzip",
            BodyCoding::Deflate => "deflate",
            BodyCoding::RawDeflate => "raw_deflate",
            BodyCoding::SniffedGzip => "sniffed_gzip",
            BodyCoding::Brotli => "brotli",
            BodyCoding::Zstd => "zstd",
        }
    }
}

/// A decoded body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodedBody {
    /// Decoded bytes, each with the raw offset it came from.
    pub view: View,
    /// Raw offset one past the body.
    pub field_end: usize,
    /// Codings undone, in the order they were undone.
    pub codings: Vec<BodyCoding>,
    /// A cap (`max_output`, `max_chunks`, `max_codings`) cut the decoding short.
    pub truncated: bool,
    /// Framing or compressed data was invalid or incomplete (what came before is kept).
    pub malformed: bool,
    /// What no stage decoded, as it was given to the stage, with raw origins.
    pub unread: Vec<View>,
}

/// Most members read from one gzip stream.
const MAX_GZIP_MEMBERS: usize = 64;
const GZIP_MAGIC: [u8; 3] = [0x1f, 0x8b, 0x08];
/// Longest chunk-size line (size, extensions) accepted.
const MAX_CHUNK_LINE: usize = 4096;
/// Coding names read from one of the two encoding headers.
const MAX_CODING_TOKENS: usize = 16;
const INFLATE_CHUNK: usize = 32 * 1024;

/// Lower-case, trimmed, comma-separated tokens of every header named `name`.
fn tokens(raw: &[u8], http: &HttpView, name: &str, cap: usize) -> Vec<String> {
    let mut out = Vec::new();
    for h in http.headers_named(raw, name) {
        for t in h.value.slice(raw).split(|&b| b == b',') {
            let t = t.trim_ascii();
            if t.is_empty() {
                continue;
            }
            // Parameters (`;q=…`) are not part of the coding name.
            let t = t.split(|&b| b == b';').next().unwrap_or(t).trim_ascii();
            if out.len() >= cap {
                return out;
            }
            out.push(
                String::from_utf8_lossy(t.get(..t.len().min(64)).unwrap_or(t)).to_ascii_lowercase(),
            );
        }
    }
    out
}

/// Undoes the codings of an HTTP request body. `None` when nothing was undone (no coding
/// declared or recognised, decoding disabled, or an empty body).
pub fn decode_body(
    raw: &[u8],
    http: &HttpView,
    body: &BodyMarkers,
    headers: &HeaderMarkers,
) -> Option<DecodedBody> {
    if !body.enabled || http.body.is_empty() {
        return None;
    }
    let span = http.body;
    let field_end = span.end;
    let mut out = DecodedBody {
        view: View::identity(span.slice(raw), span.start),
        field_end,
        ..DecodedBody::default()
    };
    // Transfer codings: `chunked` must be the last one applied.
    let mut te = tokens(raw, http, &headers.transfer_encoding, MAX_CODING_TOKENS + 1);
    out.truncated |= te.len() > MAX_CODING_TOKENS;
    te.truncate(MAX_CODING_TOKENS);
    if te.last().is_some_and(|t| t == &headers.chunked) {
        te.pop();
        let d = dechunk(raw, span.start, field_end, body.max_output, body.max_chunks);
        out.truncated |= d.truncated;
        out.malformed |= d.malformed;
        if d.framed {
            // What follows the last chunk, or the point where the framing broke.
            let rest = raw.get(d.end..field_end).unwrap_or_default();
            if !d.truncated && !is_padding(rest) {
                out.unread.push(View::identity(rest, d.end));
            }
            out.view = d.view;
            out.codings.push(BodyCoding::Chunked);
        }
    }
    // Remaining transfer codings were applied after the content codings: undo them first.
    let mut chain = tokens(raw, http, &body.content_encoding, MAX_CODING_TOKENS + 1);
    out.truncated |= chain.len() > MAX_CODING_TOKENS;
    chain.truncate(MAX_CODING_TOKENS);
    chain.extend(te);
    let d = undo_codings(&mut out.view, &chain, body, body.max_output, usize::MAX);
    out.truncated |= d.truncated;
    out.malformed |= d.malformed;
    out.unread.extend(d.unread);
    let undone = d.undone;
    out.codings.extend(d.codings);
    if undone == 0
        && body.sniff_gzip
        && out.view.bytes.starts_with(&GZIP_MAGIC)
        && let Some(r) = gunzip(&out.view, body.max_output)
    {
        out.truncated |= r.truncated;
        out.malformed |= r.malformed;
        out.unread.extend(unread_of(&out.view, &r));
        out.view = r.view;
        out.codings.push(BodyCoding::SniffedGzip);
    }
    // Also when nothing was undone but coding names were left unread, so that the caller sees it.
    (!out.codings.is_empty() || out.truncated).then_some(out)
}

/// What [`undo_codings`] did.
#[derive(Default)]
pub(crate) struct Undone {
    /// Codings undone, in the order they were undone.
    pub codings: Vec<BodyCoding>,
    /// Codings attempted.
    pub undone: usize,
    /// A cap cut the decoding short.
    pub truncated: bool,
    /// Compressed data was invalid or incomplete.
    pub malformed: bool,
    /// Bytes produced by all stages together.
    pub produced: usize,
    /// What a stage did not account for, as that stage was given it.
    pub unread: Vec<View>,
}

/// Bytes that pad a stream without saying anything.
fn is_padding(b: &[u8]) -> bool {
    b.iter().all(|c| *c == 0 || c.is_ascii_whitespace())
}

/// What a stage that read `input` and gave `r` leaves to be looked at as it is: all of the
/// input when the stream was corrupt or incomplete (where it went wrong is not known), else
/// what the decoder passed over without decoding and what follows the end of the stream.
/// What follows is left out when a cap cut the decoding, which is reported as truncation.
fn unread_of(input: &View, r: &Inflated) -> Vec<View> {
    if r.malformed {
        return vec![input.clone()];
    }
    let part = |range: Range<usize>| {
        let bytes = input.bytes.get(range.clone())?;
        (!is_padding(bytes)).then(|| View {
            bytes: bytes.to_vec(),
            origin: input.origin.get(range).unwrap_or_default().to_vec(),
        })
    };
    let mut out: Vec<View> = r.skipped.iter().cloned().filter_map(part).collect();
    if !r.truncated {
        out.extend(part(r.consumed.min(input.bytes.len())..input.bytes.len()));
    }
    out
}

/// Undoes the content codings named by `chain` (in the order they were applied), at most
/// `max_codings` of them, each producing at most `cap` bytes and all together at most
/// `total`. Stops at a coding it does not know: what is underneath cannot be reached.
pub(crate) fn undo_codings(
    view: &mut View,
    chain: &[String],
    body: &BodyMarkers,
    cap: usize,
    total: usize,
) -> Undone {
    let mut out = Undone::default();
    for t in chain.iter().rev() {
        if t == "identity" {
            continue;
        }
        let gzip = body.gzip.iter().any(|g| g == t);
        let deflate = body.deflate.iter().any(|d| d == t);
        let brotli = body.brotli.iter().any(|b| b == t);
        let zstd = body.zstd.iter().any(|z| z == t);
        if !gzip && !deflate && !brotli && !zstd {
            break;
        }
        let cap = cap.min(total.saturating_sub(out.produced));
        if out.undone >= body.max_codings || cap == 0 {
            out.truncated = true;
            break;
        }
        out.undone += 1;
        let step = if gzip {
            gunzip(view, cap).map(|r| (r, BodyCoding::Gzip))
        } else if deflate {
            undeflate(view, cap)
        } else if brotli {
            unbrotli(view, cap).map(|r| (r, BodyCoding::Brotli))
        } else {
            unzstd(view, cap, body.zstd_max_window).map(|r| (r, BodyCoding::Zstd))
        };
        match step {
            Some((r, coding)) => {
                out.truncated |= r.truncated;
                out.malformed |= r.malformed;
                out.produced = out.produced.saturating_add(r.view.len());
                out.unread.extend(unread_of(view, &r));
                *view = r.view;
                out.codings.push(coding);
            }
            None => {
                out.malformed = true;
                break;
            }
        }
    }
    out
}

/// The coding names of one header value, lower-case, at most [`MAX_CODING_TOKENS`].
pub(crate) fn coding_names(value: &[u8]) -> Vec<String> {
    value
        .split(|&b| b == b',')
        .filter_map(|t| {
            let t = t.trim_ascii();
            let t = t.split(|&b| b == b';').next().unwrap_or(t).trim_ascii();
            (!t.is_empty()).then(|| {
                String::from_utf8_lossy(t.get(..t.len().min(64)).unwrap_or(t)).to_ascii_lowercase()
            })
        })
        .take(MAX_CODING_TOKENS)
        .collect()
}

/// Result of [`dechunk`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dechunked {
    /// Re-assembled data with raw origins.
    pub view: View,
    /// At least one chunk-size line parsed (the body really is chunked).
    pub framed: bool,
    /// The terminating zero-size chunk was reached.
    pub complete: bool,
    /// `max_output` or `max_chunks` stopped the re-assembly.
    pub truncated: bool,
    /// The framing was invalid or the body ended early.
    pub malformed: bool,
    /// Raw offset one past what the framing accounted for.
    pub end: usize,
}

fn hex_val(b: u8) -> Option<u64> {
    match b {
        b'0'..=b'9' => Some(u64::from(b - b'0')),
        b'a'..=b'f' => Some(u64::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u64::from(b - b'A' + 10)),
        _ => None,
    }
}

/// Re-assembles the chunked body located at `raw[start..end]` (tolerant: bare LF line ends,
/// chunk extensions and missing trailers are accepted).
pub fn dechunk(
    raw: &[u8],
    start: usize,
    end: usize,
    max_output: usize,
    max_chunks: usize,
) -> Dechunked {
    let end = end.min(raw.len());
    let mut d = Dechunked {
        end: start,
        ..Dechunked::default()
    };
    let mut pos = start;
    let mut chunks = 0usize;
    while pos < end {
        d.end = pos;
        if chunks >= max_chunks {
            d.truncated = true;
            return d;
        }
        // Size line: hex digits, optional extensions, LF.
        let mut size: u64 = 0;
        let mut digits = 0usize;
        let mut i = pos;
        while i < end {
            let Some(v) = raw.get(i).copied().and_then(hex_val) else {
                break;
            };
            match size.checked_mul(16).and_then(|s| s.checked_add(v)) {
                Some(s) => size = s,
                None => {
                    d.malformed = true;
                    return d;
                }
            }
            digits += 1;
            i += 1;
        }
        if digits == 0 {
            d.malformed = true;
            return d;
        }
        let line_end = raw
            .get(i..end.min(i.saturating_add(MAX_CHUNK_LINE)))
            .and_then(|s| s.iter().position(|&b| b == b'\n'))
            .map(|p| i + p + 1);
        let Some(data_start) = line_end else {
            d.malformed = true;
            return d;
        };
        d.framed = true;
        chunks += 1;
        if size == 0 {
            d.complete = true;
            d.end = data_start;
            return d;
        }
        let avail = end.saturating_sub(data_start);
        let take = usize::try_from(size).unwrap_or(usize::MAX).min(avail);
        let room = max_output.saturating_sub(d.view.bytes.len());
        let copy = take.min(room);
        if let Some(bytes) = raw.get(data_start..data_start + copy) {
            d.view.bytes.extend_from_slice(bytes);
            for k in 0..copy {
                d.view
                    .origin
                    .push(u32::try_from(data_start + k).unwrap_or(u32::MAX));
            }
        }
        d.end = data_start + copy;
        if copy < take {
            d.truncated = true;
            return d;
        }
        if take < usize::try_from(size).unwrap_or(usize::MAX) {
            d.malformed = true;
            return d;
        }
        pos = data_start + take;
        d.end = pos;
        // Chunk data is followed by CRLF (or a bare LF).
        match raw.get(pos..end) {
            Some([b'\r', b'\n', ..]) => pos += 2,
            Some([b'\n', ..]) => pos += 1,
            Some([]) | None => {
                d.malformed = true;
                return d;
            }
            Some(_) => {
                d.malformed = true;
                return d;
            }
        }
    }
    // The body ended without the zero-size chunk.
    d.end = pos.min(end);
    d.malformed = true;
    d
}

/// Result of one inflate stage.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inflated {
    /// Inflated bytes with origins mapped proportionally onto the input's origins.
    pub view: View,
    /// `max_output` was reached before the end of the stream.
    pub truncated: bool,
    /// Corrupt or incomplete compressed data (what came before is kept).
    pub malformed: bool,
    /// Input bytes the stream accounted for (meaningful when it ended cleanly).
    pub consumed: usize,
    /// Ranges of the input that the decoder passed over without decoding (Zstandard
    /// skippable frames, Brotli metadata blocks).
    pub skipped: Vec<Range<usize>>,
}

/// Inflates `data` (with this framing), producing at most `cap` bytes. Returns the bytes,
/// the input consumed, whether the cap cut it, and whether the stream was corrupt or
/// incomplete.
fn inflate_bounded(data: &[u8], format: DataFormat, cap: usize) -> (Vec<u8>, usize, bool, bool) {
    let mut state = InflateState::new_boxed(format);
    let mut out = Vec::new();
    let mut consumed = 0usize;
    let mut buf = vec![0u8; INFLATE_CHUNK.min(cap.max(1))];
    loop {
        let rest = data.get(consumed..).unwrap_or_default();
        let res = inflate(&mut state, rest, &mut buf, MZFlush::None);
        consumed = consumed.saturating_add(res.bytes_consumed).min(data.len());
        let written = buf.get(..res.bytes_written).unwrap_or_default();
        let room = cap.saturating_sub(out.len());
        if written.len() > room {
            out.extend_from_slice(written.get(..room).unwrap_or_default());
            return (out, consumed, true, false);
        }
        out.extend_from_slice(written);
        match res.status {
            Ok(MZStatus::StreamEnd) => return (out, consumed, false, false),
            Ok(_) => {
                if res.bytes_consumed == 0 && res.bytes_written == 0 {
                    // No progress: the input ended before the stream did.
                    return (out, consumed, false, true);
                }
                if out.len() >= cap {
                    // Exactly at the cap: one more byte tells whether output remains.
                    let mut probe = [0u8; 1];
                    let rest = data.get(consumed..).unwrap_or_default();
                    let more = inflate(&mut state, rest, &mut probe, MZFlush::None);
                    let ended = matches!(more.status, Ok(MZStatus::StreamEnd));
                    return (
                        out,
                        consumed,
                        more.bytes_written > 0,
                        !ended && more.bytes_written == 0,
                    );
                }
            }
            Err(MZError::Buf) => return (out, consumed, false, true),
            Err(_) => return (out, consumed, false, true),
        }
    }
}

/// Builds the view of `bytes` inflated from `input[from..from + used]`, mapping each output
/// byte proportionally onto the input bytes.
fn proportional(input: &View, from: usize, used: usize, bytes: Vec<u8>) -> View {
    let n = bytes.len();
    let used = used.max(1);
    let mut origin = Vec::with_capacity(n);
    let fallback = input.origin.last().copied().unwrap_or(0);
    for i in 0..n {
        let rel = (i as u64).saturating_mul(used as u64) / (n.max(1) as u64);
        let idx = from.saturating_add(usize::try_from(rel).unwrap_or(usize::MAX));
        origin.push(input.origin.get(idx).copied().unwrap_or(fallback));
    }
    View { bytes, origin }
}

/// Length of the gzip member header at the start of `b` (RFC 1952 §2.3), if valid.
fn gzip_header_len(b: &[u8]) -> Option<usize> {
    if !b.starts_with(&GZIP_MAGIC) {
        return None;
    }
    let flg = *b.get(3)?;
    let mut pos = 10usize;
    if b.len() < pos {
        return None;
    }
    if flg & 0x04 != 0 {
        let lo = usize::from(*b.get(pos)?);
        let hi = usize::from(*b.get(pos + 1)?);
        pos = pos.checked_add(2)?.checked_add(lo | (hi << 8))?;
    }
    for bit in [0x08u8, 0x10] {
        if flg & bit != 0 {
            let nul = b.get(pos..)?.iter().position(|&c| c == 0)?;
            pos = pos.checked_add(nul)?.checked_add(1)?;
        }
    }
    if flg & 0x02 != 0 {
        pos = pos.checked_add(2)?;
    }
    (pos <= b.len()).then_some(pos)
}

/// Inflates a gzip stream, member after member (`None` when the first header is invalid). A
/// member whose trailer does not give its length is reported as malformed.
pub fn gunzip(input: &View, cap: usize) -> Option<Inflated> {
    let data = input.bytes.as_slice();
    gzip_header_len(data)?;
    let mut view = View::default();
    let mut at = 0usize;
    let mut members = 0usize;
    let (mut truncated, mut malformed) = (false, false);
    while let Some(hdr) = data.get(at..).and_then(gzip_header_len) {
        if members >= MAX_GZIP_MEMBERS {
            truncated = true;
            break;
        }
        members += 1;
        let from = at.saturating_add(hdr);
        let room = cap.saturating_sub(view.len());
        let (bytes, used, cut, bad) =
            inflate_bounded(data.get(from..).unwrap_or_default(), DataFormat::Raw, room);
        let length = bytes.len();
        let member = proportional(input, from, used, bytes);
        view.bytes.extend(member.bytes);
        view.origin.extend(member.origin);
        at = from.saturating_add(used);
        truncated |= cut;
        malformed |= bad;
        if cut || bad {
            break;
        }
        // CRC-32, then the length modulo 2^32.
        let given = data
            .get(at.saturating_add(4)..at.saturating_add(8))
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes);
        // Truncating the length is the format's own rule.
        if given != Some(length as u32) {
            malformed = true;
            break;
        }
        at = at.saturating_add(8);
    }
    Some(Inflated {
        view,
        truncated,
        malformed,
        consumed: at.min(data.len()),
        skipped: Vec::new(),
    })
}

/// True when `b` starts with a valid zlib header (RFC 1950 §2.2).
fn zlib_header(b: &[u8]) -> bool {
    match (b.first(), b.get(1)) {
        (Some(&cmf), Some(&flg)) => {
            cmf & 0x0f == 8 && cmf >> 4 <= 7 && (u16::from(cmf) * 256 + u16::from(flg)) % 31 == 0
        }
        _ => false,
    }
}

/// Inflates a `deflate` body: zlib framing when the header says so, raw DEFLATE otherwise.
pub fn undeflate(input: &View, cap: usize) -> Option<(Inflated, BodyCoding)> {
    let (format, coding) = if zlib_header(&input.bytes) {
        (DataFormat::ZLibIgnoreChecksum, BodyCoding::Deflate)
    } else {
        (DataFormat::Raw, BodyCoding::RawDeflate)
    };
    let (bytes, used, truncated, malformed) = inflate_bounded(&input.bytes, format, cap);
    if bytes.is_empty() && malformed {
        return None;
    }
    Some((
        Inflated {
            view: proportional(input, 0, used, bytes),
            truncated,
            malformed,
            consumed: used,
            skipped: Vec::new(),
        },
        coding,
    ))
}

/// Reads `source` to its end into `out`, up to `cap` bytes in all. Returns whether the cap cut
/// it and whether the data was corrupt or incomplete (what came before is kept).
fn read_bounded(source: &mut impl Read, cap: usize, out: &mut Vec<u8>) -> (bool, bool) {
    let mut buf = vec![0u8; INFLATE_CHUNK];
    loop {
        match source.read(&mut buf) {
            Ok(0) => return (false, false),
            Ok(n) => {
                let written = buf.get(..n).unwrap_or_default();
                let room = cap.saturating_sub(out.len());
                out.extend_from_slice(written.get(..room).unwrap_or(written));
                if written.len() > room {
                    return (true, false);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return (false, true),
        }
    }
}

/// Decodes a Brotli body (`None` when nothing could be decoded). The window is at most the
/// 16 MiB of RFC 7932; the large-window extension is not enabled.
pub fn unbrotli(input: &View, cap: usize) -> Option<Inflated> {
    let data = input.bytes.as_slice();
    // The streaming call, not the reader: the reader buffers past the end of the stream and
    // cannot say where it was.
    let mut state = BrotliState::new(
        StandardAlloc::default(),
        StandardAlloc::default(),
        StandardAlloc::default(),
    );
    // One byte at a time: the decoder says only afterwards that what it took was a metadata
    // block, and that it is one holds until the next block header.
    let mut available_in = 0usize;
    let mut fed = 0usize;
    let mut consumed = 0usize;
    let mut total = 0usize;
    let mut buf = vec![0u8; INFLATE_CHUNK];
    let mut bytes = Vec::new();
    let (mut truncated, mut malformed) = (false, false);
    let mut skipped: Vec<Range<usize>> = Vec::new();
    let mut metadata_from: Option<usize> = None;
    loop {
        if available_in == 0 && fed < data.len() {
            (available_in, fed) = (1, fed + 1);
        }
        let before = consumed;
        let mut available_out = buf.len();
        let mut written = 0usize;
        let status = BrotliDecompressStream(
            &mut available_in,
            &mut consumed,
            data,
            &mut available_out,
            &mut written,
            &mut buf,
            &mut total,
            &mut state,
        );
        if state.is_metadata != 0 {
            metadata_from.get_or_insert(before.saturating_sub(METADATA_HEADER));
        } else if let Some(from) = metadata_from.take() {
            skip(&mut skipped, from..consumed);
        }
        let produced = buf.get(..written).unwrap_or(&buf);
        let room = cap.saturating_sub(bytes.len());
        bytes.extend_from_slice(produced.get(..room).unwrap_or(produced));
        if produced.len() > room {
            truncated = true;
            break;
        }
        match status {
            BrotliResult::ResultSuccess => break,
            BrotliResult::NeedsMoreInput if fed < data.len() => {
                (available_in, fed) = (available_in + 1, fed + 1);
            }
            BrotliResult::NeedsMoreOutput if written > 0 => {}
            _ => {
                malformed = true;
                break;
            }
        }
    }
    if bytes.is_empty() && malformed {
        return None;
    }
    let consumed = consumed.min(data.len());
    if let Some(from) = metadata_from {
        skip(&mut skipped, from..consumed);
    }
    Some(Inflated {
        view: proportional(input, 0, consumed, bytes),
        truncated,
        malformed,
        consumed,
        skipped,
    })
}

/// Bytes before the point where a metadata block is noticed that may belong to it.
const METADATA_HEADER: usize = 16;
/// Most separate ranges a Brotli stage reports; the last grows to take in what follows.
const MAX_SKIPPED: usize = 16;

/// Adds `range`, which starts no earlier than those before it.
fn skip(skipped: &mut Vec<Range<usize>>, range: Range<usize>) {
    let full = skipped.len() >= MAX_SKIPPED;
    match skipped.last_mut() {
        Some(last) if full || range.start <= last.end => last.end = range.end.max(last.end),
        _ => skipped.push(range),
    }
}

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
/// Skippable frames use the sixteen magic numbers from this one.
const ZSTD_SKIPPABLE: u32 = 0x184D_2A50;
/// Most frames read from one body.
const MAX_ZSTD_FRAMES: usize = 64;

/// Decodes a Zstandard body, frame after frame (`None` when nothing could be decoded). A
/// frame asking for a window above `max_window` is refused; dictionaries are not supported.
pub fn unzstd(input: &View, cap: usize, max_window: u64) -> Option<Inflated> {
    let data = input.bytes.as_slice();
    let word = |at: usize| {
        let bytes = data.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    };
    let mut bytes = Vec::new();
    let mut skipped = Vec::new();
    let mut at = 0usize;
    let mut frames = 0usize;
    let (mut truncated, mut malformed) = (false, false);
    while at < data.len() && !truncated && !malformed {
        if frames >= MAX_ZSTD_FRAMES {
            truncated = true;
            break;
        }
        match word(at) {
            Some(m) if m & 0xFFFF_FFF0 == ZSTD_SKIPPABLE => {
                let next = word(at.saturating_add(4))
                    .and_then(|n| usize::try_from(n).ok())
                    .and_then(|n| at.checked_add(8)?.checked_add(n));
                match next {
                    Some(next) if next <= data.len() => {
                        skipped.push(at.saturating_add(8)..next);
                        at = next;
                    }
                    _ => malformed = true,
                }
            }
            Some(ZSTD_MAGIC) => {
                let mut rest = data.get(at..).unwrap_or_default();
                match ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
                    &mut rest, max_window,
                ) {
                    Ok(mut frame) => {
                        (truncated, malformed) = read_bounded(&mut frame, cap, &mut bytes);
                    }
                    Err(_) => malformed = true,
                }
                at = data
                    .len()
                    .saturating_sub(rest.len())
                    .max(at.saturating_add(4));
            }
            // What follows the frames is no frame: trailing data, not a broken stream.
            _ if frames > 0 => break,
            _ => malformed = true,
        }
        frames += 1;
    }
    if bytes.is_empty() && (malformed || frames == 0) {
        return None;
    }
    Some(Inflated {
        view: proportional(input, 0, at.min(data.len()), bytes),
        truncated,
        malformed,
        consumed: at.min(data.len()),
        skipped,
    })
}

// ---------------------------------------------------------------------------------------------
// multipart
// ---------------------------------------------------------------------------------------------

/// Longest boundary accepted (RFC 2046 allows 70).
const MAX_BOUNDARY: usize = 200;
/// Header lines of one part that are read as headers.
const MAX_PART_HEADERS: usize = 16;

/// One header line of a part, other than its disposition: ranges into the body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PartHeader {
    /// The name (empty for a line without a colon).
    pub name: Range<usize>,
    /// The value without surrounding spaces.
    pub value: Range<usize>,
}

/// One part of a multipart body, as ranges into the body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Part {
    pub headers: Vec<PartHeader>,
    /// `name` of the disposition (inside the quotes).
    pub name: Option<Range<usize>>,
    /// `filename` or `filename*` of the disposition; there may be several.
    pub filenames: Vec<Range<usize>>,
    pub content: Range<usize>,
}

/// A multipart body taken apart.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Multipart {
    pub parts: Vec<Part>,
    /// What is in no part: preamble, epilogue, and whatever follows the last part split.
    pub outside: Vec<Range<usize>>,
    /// Not every part was taken apart: more parts than the cap, or a part with more header
    /// lines than are read as headers.
    pub overflow: bool,
}

/// The boundary a `multipart/*` content type declares.
pub(crate) fn multipart_boundary(content_type: &[u8]) -> Option<Vec<u8>> {
    let media = content_type.trim_ascii_start();
    if !media
        .get(..10)
        .is_some_and(|m| m.eq_ignore_ascii_case(b"multipart/"))
    {
        return None;
    }
    let (_, value) = params(media).into_iter().find(|(k, _)| {
        media
            .get(k.clone())
            .unwrap_or_default()
            .eq_ignore_ascii_case(b"boundary")
    })?;
    let boundary = media.get(value)?;
    (!boundary.is_empty() && boundary.len() <= MAX_BOUNDARY).then(|| boundary.to_vec())
}

/// Splits `body` at the delimiter lines of `boundary`; `None` when there is none.
pub(crate) fn split_multipart(body: &[u8], boundary: &[u8], max_parts: usize) -> Option<Multipart> {
    let mut delimiter = b"--".to_vec();
    delimiter.extend_from_slice(boundary);
    // (start of the delimiter line, start of the next line, closing delimiter)
    let mut marks: Vec<(usize, usize, bool)> = Vec::new();
    let mut at = 0usize;
    while at < body.len() {
        let rest = body.get(at..).unwrap_or_default();
        let next = rest
            .iter()
            .position(|&b| b == b'\n')
            .map_or(body.len(), |p| at + p + 1);
        if let Some(tail) = rest.strip_prefix(delimiter.as_slice()) {
            let closing = tail.starts_with(b"--");
            marks.push((at, next, closing));
            if closing || marks.len() > max_parts {
                break;
            }
        }
        at = next;
    }
    let first = marks.first()?;
    let mut out = Multipart::default();
    if first.0 > 0 {
        out.outside.push(0..first.0);
    }
    for (i, &(start, from, closing)) in marks.iter().enumerate() {
        if closing {
            if from < body.len() {
                out.outside.push(from..body.len());
            }
            break;
        }
        if out.parts.len() >= max_parts {
            out.outside.push(start..body.len());
            out.overflow = true;
            break;
        }
        let mut to = marks.get(i + 1).map_or(body.len(), |m| m.0).max(from);
        if marks.get(i + 1).is_some() {
            // The line break before a delimiter belongs to the delimiter.
            for end in *b"\n\r" {
                if to > from && body.get(to - 1) == Some(&end) {
                    to -= 1;
                }
            }
        }
        let (part, headers_cut) = one_part(body, from..to);
        out.overflow |= headers_cut;
        out.parts.push(part);
    }
    Some(out)
}

/// The part, and whether header lines were left among its content.
fn one_part(body: &[u8], span: Range<usize>) -> (Part, bool) {
    let mut part = Part::default();
    let mut at = span.start;
    let mut ended = false;
    for _ in 0..MAX_PART_HEADERS {
        let rest = body.get(at..span.end).unwrap_or_default();
        if rest.is_empty() {
            ended = true;
            break;
        }
        let (mut len, used) = rest
            .iter()
            .position(|&b| b == b'\n')
            .map_or((rest.len(), rest.len()), |p| (p, p + 1));
        if len > 0 && rest.get(len - 1) == Some(&b'\r') {
            len -= 1;
        }
        let line = at..at + len;
        at += used;
        if len == 0 {
            ended = true;
            break;
        }
        let text = body.get(line.clone()).unwrap_or_default();
        let Some(colon) = text.iter().position(|&b| b == b':') else {
            part.headers.push(PartHeader {
                name: line.start..line.start,
                value: line,
            });
            continue;
        };
        let name = line.start..line.start + colon;
        let value = text.get(colon + 1..).unwrap_or_default();
        let base = line.start + colon + 1 + (value.len() - value.trim_ascii_start().len());
        let value = value.trim_ascii();
        let is_disposition = body
            .get(name.clone())
            .unwrap_or_default()
            .trim_ascii()
            .eq_ignore_ascii_case(b"content-disposition");
        if !is_disposition {
            part.headers.push(PartHeader {
                name,
                value: base..base + value.len(),
            });
            continue;
        }
        for (k, v) in params(value) {
            let key = value.get(k).unwrap_or_default();
            let v = base + v.start..base + v.end;
            if key.eq_ignore_ascii_case(b"name") {
                part.name.get_or_insert(v);
            } else if key.eq_ignore_ascii_case(b"filename")
                || key.eq_ignore_ascii_case(b"filename*")
            {
                part.filenames.push(v);
            }
        }
    }
    part.content = at..span.end;
    let cut = !ended && at < span.end;
    (part, cut)
}

/// The `;key=value` parameters of a header value as `(key, value)` ranges; a quoted value's
/// range is what stands between the quotes.
fn params(value: &[u8]) -> Vec<(Range<usize>, Range<usize>)> {
    const MOST: usize = 16;
    let mut out = Vec::new();
    let find = |from: usize, stop: &[u8]| {
        value
            .get(from..)
            .and_then(|r| r.iter().position(|b| stop.contains(b)))
            .map_or(value.len(), |p| from + p)
    };
    let skip_space = |mut i: usize| {
        while value.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        i
    };
    let trimmed = |from: usize, to: usize| {
        let piece = value.get(from..to).unwrap_or_default();
        from..from + piece.trim_ascii_end().len()
    };
    let mut i = find(0, b";");
    while i < value.len() && out.len() < MOST {
        let key_start = skip_space(i + 1);
        let key_end = find(key_start, b";=");
        if value.get(key_end) != Some(&b'=') {
            i = key_end;
            continue;
        }
        let mut start = skip_space(key_end + 1);
        let range = if value.get(start) == Some(&b'"') {
            start += 1;
            let mut j = start;
            while j < value.len() && value.get(j) != Some(&b'"') {
                // An escaped quote does not end the value.
                j += if value.get(j) == Some(&b'\\') && value.get(j + 1) == Some(&b'"') {
                    2
                } else {
                    1
                };
            }
            let j = j.min(value.len());
            i = find(j, b";");
            start..j
        } else {
            i = find(start, b";");
            trimmed(start, i)
        };
        out.push((trimmed(key_start, key_end), range));
    }
    out
}

/// Undoes base64 transfer encoding (white space ignored, padding optional). `None` when the
/// data is not base64.
pub(crate) fn unbase64(input: &View) -> Option<View> {
    use base64::Engine as _;
    use base64::engine::DecodePaddingMode;
    use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};

    let engine = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let packed: Vec<u8> = input
        .bytes
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let bytes = engine.decode(packed).ok()?;
    Some(proportional(input, 0, input.bytes.len(), bytes))
}

/// Undoes quoted-printable transfer encoding (RFC 2045): `=XX` and soft line breaks.
pub(crate) fn unquote_printable(input: &View) -> View {
    let data = input.bytes.as_slice();
    let hex = |i: usize| data.get(i).and_then(|&b| hex_val(b));
    let mut out = View::default();
    let mut i = 0usize;
    while i < data.len() {
        let mut byte = data.get(i).copied();
        let mut used = 1;
        if byte == Some(b'=') {
            match (hex(i + 1), hex(i + 2)) {
                (Some(h), Some(l)) => {
                    byte = u8::try_from(h * 16 + l).ok();
                    used = 3;
                }
                _ if data.get(i + 1) == Some(&b'\n') => (byte, used) = (None, 2),
                _ if data.get(i + 1..i + 3) == Some(b"\r\n") => (byte, used) = (None, 3),
                _ => {}
            }
        }
        if let Some(b) = byte {
            out.bytes.push(b);
            out.origin
                .push(input.origin.get(i).copied().unwrap_or(u32::MAX));
        }
        i += used;
    }
    out
}
