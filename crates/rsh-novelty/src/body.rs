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
//! [`DecodedBody::truncated`]. Time and memory are linear in the body plus `max_output` per
//! stage, and at most `max_codings` content codings are undone, so a nested "zip bomb" stops
//! at the cap.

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
}

const GZIP_MAGIC: [u8; 3] = [0x1f, 0x8b, 0x08];
/// Longest chunk-size line (size, extensions) accepted.
const MAX_CHUNK_LINE: usize = 4096;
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
    let mut te = tokens(raw, http, &headers.transfer_encoding, 16);
    if te.last().is_some_and(|t| t == &headers.chunked) {
        te.pop();
        let d = dechunk(raw, span.start, field_end, body.max_output, body.max_chunks);
        out.truncated |= d.truncated;
        out.malformed |= d.malformed;
        if d.framed {
            out.view = d.view;
            out.codings.push(BodyCoding::Chunked);
        }
    }
    // Remaining transfer codings were applied after the content codings: undo them first.
    let mut chain = tokens(raw, http, &body.content_encoding, 16);
    chain.extend(te);
    let mut undone = 0usize;
    for t in chain.iter().rev() {
        if t == "identity" {
            continue;
        }
        let gzip = body.gzip.iter().any(|g| g == t);
        let deflate = body.deflate.iter().any(|d| d == t);
        if !gzip && !deflate {
            // An unknown coding: what is underneath cannot be reached.
            break;
        }
        if undone >= body.max_codings {
            out.truncated = true;
            break;
        }
        undone += 1;
        let step = if gzip {
            gunzip(&out.view, body.max_output).map(|r| (r, BodyCoding::Gzip))
        } else {
            undeflate(&out.view, body.max_output)
        };
        match step {
            Some((r, coding)) => {
                out.truncated |= r.truncated;
                out.malformed |= r.malformed;
                out.view = r.view;
                out.codings.push(coding);
            }
            None => {
                out.malformed = true;
                break;
            }
        }
    }
    if undone == 0
        && body.sniff_gzip
        && out.view.bytes.starts_with(&GZIP_MAGIC)
        && let Some(r) = gunzip(&out.view, body.max_output)
    {
        out.truncated |= r.truncated;
        out.malformed |= r.malformed;
        out.view = r.view;
        out.codings.push(BodyCoding::SniffedGzip);
    }
    (!out.codings.is_empty()).then_some(out)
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
    let mut d = Dechunked::default();
    let mut pos = start;
    let mut chunks = 0usize;
    while pos < end {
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
        if copy < take {
            d.truncated = true;
            return d;
        }
        if take < usize::try_from(size).unwrap_or(usize::MAX) {
            d.malformed = true;
            return d;
        }
        pos = data_start + take;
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

/// Inflates a gzip member (`None` when the header is invalid).
pub fn gunzip(input: &View, cap: usize) -> Option<Inflated> {
    let hdr = gzip_header_len(&input.bytes)?;
    let data = input.bytes.get(hdr..)?;
    let (bytes, used, truncated, malformed) = inflate_bounded(data, DataFormat::Raw, cap);
    Some(Inflated {
        view: proportional(input, hdr, used, bytes),
        truncated,
        malformed,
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
        },
        coding,
    ))
}
