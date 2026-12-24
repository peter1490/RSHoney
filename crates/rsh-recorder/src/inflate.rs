//! Decoded companions of streams that switch compression on in band.
//!
//! Some protocols turn compression on part-way through a connection: IMAP `COMPRESS=DEFLATE`
//! (RFC 4978) makes both directions raw DEFLATE from the line after the tagged `OK`. The
//! recorder keeps storing the stream byte for byte as it crossed; the caller marks "from this
//! offset, direction X is raw DEFLATE" with [`crate::StreamHandle::inflate_from`], and the
//! session's captures then include `inflated.pcapng`: one synthesised conversation per marked
//! stream carrying the **decoded** bytes of its marked directions (from the mark on), with the
//! timestamps of the compressed chunks they came from. The manifest lists one
//! [`InflateRecord`] per marked direction.
//!
//! Decoding is bounded against decompression bombs ([`InflateConfig`]): a direction stops
//! decoding once its output reaches `max_output_bytes` or exceeds `max_ratio` times its
//! compressed input (plus [`RATIO_SLACK_BYTES`]). Corrupt input, a recording gap inside the
//! compressed region or a mark that arrives after the bytes it designates were already
//! spilled also stop that direction; the reason is the record's [`InflateOutcome`].
//!
//! SSH `zlib@openssh.com` is out of scope: the recorder sees SSH as ciphertext, and the
//! compressed payloads live inside encrypted packets, not as a byte stream.

use std::time::Duration;

use bytes::Bytes;
use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};
use serde::{Deserialize, Serialize};

use crate::stamp::Stamp;
use crate::transcript::{Direction, Layer, StreamId, Transcript, TranscriptItem};

/// Output a direction may produce beyond `max_ratio × input` before the ratio bound applies
/// (small inputs legitimately expand a lot).
pub const RATIO_SLACK_BYTES: u64 = 1 << 20;

/// Output buffer used per `inflate` call.
const OUT_CHUNK: usize = 32 * 1024;

/// Compression format of a marked direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InflateFormat {
    /// Raw DEFLATE (RFC 1951), no header: IMAP `COMPRESS=DEFLATE`.
    RawDeflate,
    /// DEFLATE with a zlib header and Adler-32 trailer (RFC 1950).
    Zlib,
}

impl InflateFormat {
    fn data_format(self) -> DataFormat {
        match self {
            Self::RawDeflate => DataFormat::Raw,
            Self::Zlib => DataFormat::Zlib,
        }
    }
}

/// Bounds on decoded companions (`RecorderConfig::inflate`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InflateConfig {
    /// Decoded bytes produced per marked direction; decoding stops there (0: never decode).
    pub max_output_bytes: u64,
    /// Decoded bytes may not exceed this many times the compressed bytes consumed (plus
    /// [`RATIO_SLACK_BYTES`]); 0 disables the ratio bound.
    pub max_ratio: u64,
    /// Streams per session that may be marked.
    pub max_streams: u32,
}

impl Default for InflateConfig {
    fn default() -> Self {
        Self {
            max_output_bytes: 16 * 1024 * 1024,
            max_ratio: 200,
            max_streams: 8,
        }
    }
}

/// Why decoding of a direction stopped (or that it did not).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InflateOutcome {
    /// The session ended with the direction still decoding (or never reaching its mark).
    Open,
    /// The compressed stream ended (final block); later bytes are carried as they are.
    StreamEnd,
    /// `max_output_bytes` reached.
    OutputLimit,
    /// The output exceeded `max_ratio` times the input.
    RatioLimit,
    /// The compressed data is not valid for the format.
    Corrupt,
    /// Bytes inside the compressed region were not recorded (a recording limit).
    Gap,
    /// The mark designates bytes a spill had already written out; nothing was decoded.
    LateMark,
}

impl InflateOutcome {
    /// Whether the companion lacks decoded bytes because of this outcome.
    pub fn incomplete(self) -> bool {
        !matches!(self, Self::Open | Self::StreamEnd)
    }
}

/// One marked direction, as listed in the session manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InflateRecord {
    pub stream: StreamId,
    pub direction: Direction,
    pub format: InflateFormat,
    /// Offset in the direction's byte stream (bytes seen, recorded or not) where compression
    /// starts.
    pub offset: u64,
    /// Compressed bytes fed to the decoder.
    pub compressed_bytes: u64,
    /// Decoded bytes written to the companion.
    pub inflated_bytes: u64,
    pub outcome: InflateOutcome,
    /// Bounds in force (copied so the manifest shows them).
    pub max_output_bytes: u64,
    pub max_ratio: u64,
}

/// A mark set by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InflateMark {
    pub(crate) offset: u64,
    pub(crate) format: InflateFormat,
}

#[derive(Clone)]
struct DirState {
    mark: Option<InflateMark>,
    /// Bytes of the source direction seen so far (data and gaps).
    pos: u64,
    dec: Option<Box<InflateState>>,
    stopped: Option<InflateOutcome>,
    consumed: u64,
    produced: u64,
}

impl DirState {
    fn new(pos: u64) -> Self {
        Self {
            mark: None,
            pos,
            dec: None,
            stopped: None,
            consumed: 0,
            produced: 0,
        }
    }
}

/// The decoded companion of one marked stream, carried across spills.
#[derive(Clone)]
pub(crate) struct Companion {
    source: StreamId,
    dirs: [DirState; 2],
    max_output: u64,
    max_ratio: u64,
    /// Some decoded bytes were emitted (before that, control items are not carried: a
    /// companion that never decodes anything stays empty).
    emitted: bool,
    /// Where the companion's synthesis stopped (spilled captures).
    pub(crate) cursor: Option<crate::synth::SynthCursor>,
}

fn dir_of(i: usize) -> Direction {
    if i == 0 {
        Direction::Inbound
    } else {
        Direction::Outbound
    }
}

impl Companion {
    /// A companion of `source`, whose directions have already carried `pos` bytes (spilled
    /// before the companion existed).
    pub(crate) fn new(source: StreamId, pos: [u64; 2], cfg: &InflateConfig) -> Self {
        Self {
            source,
            dirs: [DirState::new(pos[0]), DirState::new(pos[1])],
            max_output: cfg.max_output_bytes,
            max_ratio: cfg.max_ratio,
            emitted: false,
            cursor: None,
        }
    }

    /// Takes the stream's current marks. A mark is fixed once seen; a mark behind bytes
    /// already gone is a late mark.
    pub(crate) fn set_marks(&mut self, marks: [Option<InflateMark>; 2]) {
        for (d, m) in self.dirs.iter_mut().zip(marks) {
            if d.mark.is_none()
                && let Some(m) = m
            {
                d.mark = Some(m);
                if m.offset < d.pos {
                    d.stopped = Some(InflateOutcome::LateMark);
                }
            }
        }
    }

    /// The companion transcript for `src.items[start..]` (the source's items recorded since
    /// the last call), advancing the decoders.
    pub(crate) fn feed(&mut self, src: &Transcript, start: usize) -> Transcript {
        let mut spec = src.spec.clone();
        spec.layer = Layer::Plaintext;
        spec.parent = Some(self.source);
        spec.label = Some(match &src.spec.label {
            Some(l) => format!("inflated {l}"),
            None => "inflated".to_owned(),
        });
        let mut out = Transcript::new(self.source, spec, src.opened);
        for item in src.items.iter().skip(start) {
            match item {
                TranscriptItem::Data { dir, at, data } => self.data(&mut out, *dir, *at, data),
                TranscriptItem::Gap { dir, len } => {
                    let i = dir.index();
                    if let Some(d) = self.dirs.get_mut(i) {
                        let end = d.pos.saturating_add(*len);
                        let in_region = d.mark.is_some_and(|m| end > m.offset);
                        if in_region && d.stopped.is_none() {
                            d.stopped = Some(InflateOutcome::Gap);
                            d.dec = None;
                            out.items.push(TranscriptItem::Truncated {
                                at: Stamp {
                                    wall: src.last_wall(),
                                    mono: last_mono(&out, src),
                                },
                                reason: format!(
                                    "{len} bytes {dir:?} not recorded inside the compressed \
                                     region; decoding stopped"
                                ),
                            });
                        }
                        d.pos = end;
                    }
                }
                TranscriptItem::Fin { .. }
                | TranscriptItem::Truncated { .. }
                | TranscriptItem::End { .. } => out.items.push(item.clone()),
            }
        }
        if !self.emitted {
            if out
                .items
                .iter()
                .any(|i| matches!(i, TranscriptItem::Data { .. }))
            {
                self.emitted = true;
            } else {
                out.items.clear();
            }
        }
        out
    }

    fn data(&mut self, out: &mut Transcript, dir: Direction, at: Stamp, data: &Bytes) {
        let i = dir.index();
        let (max_output, max_ratio) = (self.max_output, self.max_ratio);
        let Some(d) = self.dirs.get_mut(i) else {
            return;
        };
        let len = data.len() as u64;
        let start = d.pos;
        d.pos = d.pos.saturating_add(len);
        let Some(mark) = d.mark else {
            return;
        };
        if d.pos <= mark.offset {
            return;
        }
        // Bytes of this chunk from the mark on.
        let skip = usize::try_from(mark.offset.saturating_sub(start)).unwrap_or(usize::MAX);
        let tail = data.get(skip..).unwrap_or(&[]);
        match d.stopped {
            Some(InflateOutcome::StreamEnd) => {
                // After the final block the bytes are carried as they are.
                if !tail.is_empty() {
                    out.push_data(dir, at, Bytes::copy_from_slice(tail));
                }
                return;
            }
            Some(_) => return,
            None => {}
        }
        let dec = d
            .dec
            .get_or_insert_with(|| InflateState::new_boxed(mark.format.data_format()));
        let mut input = tail;
        let mut decoded: Vec<u8> = Vec::new();
        let mut buf = vec![0u8; OUT_CHUNK];
        let mut stop: Option<InflateOutcome> = None;
        // The decoder holds output back when its window fills: it is called until it gives
        // nothing more, with or without input left.
        let mut drain = false;
        while !input.is_empty() || drain {
            let room = max_output.saturating_sub(d.produced);
            if room == 0 && !input.is_empty() {
                stop = Some(InflateOutcome::OutputLimit);
                break;
            }
            let r = inflate(dec, input, &mut buf, MZFlush::None);
            let consumed = r.bytes_consumed.min(input.len());
            input = input.get(consumed..).unwrap_or(&[]);
            d.consumed = d.consumed.saturating_add(consumed as u64);
            let written = r.bytes_written.min(buf.len());
            drain = written > 0;
            let keep = usize::try_from(room).unwrap_or(usize::MAX).min(written);
            decoded.extend_from_slice(buf.get(..keep).unwrap_or(&[]));
            d.produced = d.produced.saturating_add(keep as u64);
            if keep < written {
                stop = Some(InflateOutcome::OutputLimit);
                break;
            }
            if max_ratio > 0
                && d.produced
                    > max_ratio
                        .saturating_mul(d.consumed)
                        .saturating_add(RATIO_SLACK_BYTES)
            {
                stop = Some(InflateOutcome::RatioLimit);
                break;
            }
            match r.status {
                Ok(MZStatus::StreamEnd) => {
                    stop = Some(InflateOutcome::StreamEnd);
                    break;
                }
                Ok(_) => {
                    if consumed == 0 && written == 0 {
                        break;
                    }
                }
                // No progress possible without more input.
                Err(MZError::Buf) => break,
                Err(_) => {
                    stop = Some(InflateOutcome::Corrupt);
                    break;
                }
            }
        }
        if !decoded.is_empty() {
            out.push_data(dir, at, Bytes::from(decoded));
        }
        if let Some(why) = stop {
            d.stopped = Some(why);
            d.dec = None;
            if why == InflateOutcome::StreamEnd {
                if !input.is_empty() {
                    out.push_data(dir, at, Bytes::copy_from_slice(input));
                }
            } else {
                out.items.push(TranscriptItem::Truncated {
                    at,
                    reason: format!("decoding of {dir:?} stopped: {why:?}"),
                });
            }
        }
    }

    /// One record per marked direction.
    pub(crate) fn records(&self) -> Vec<InflateRecord> {
        self.dirs
            .iter()
            .enumerate()
            .filter_map(|(i, d)| {
                let m = d.mark?;
                Some(InflateRecord {
                    stream: self.source,
                    direction: dir_of(i),
                    format: m.format,
                    offset: m.offset,
                    compressed_bytes: d.consumed,
                    inflated_bytes: d.produced,
                    outcome: d.stopped.unwrap_or(InflateOutcome::Open),
                    max_output_bytes: self.max_output,
                    max_ratio: self.max_ratio,
                })
            })
            .collect()
    }

    /// Whether some marked direction lacks decoded bytes.
    pub(crate) fn incomplete(&self) -> bool {
        self.dirs
            .iter()
            .any(|d| d.mark.is_some() && d.stopped.is_some_and(InflateOutcome::incomplete))
    }
}

/// Monotonic time of the last item of `out`, else of `src`, else its opening.
fn last_mono(out: &Transcript, src: &Transcript) -> Duration {
    out.items
        .iter()
        .rev()
        .chain(src.items.iter().rev())
        .find_map(TranscriptItem::mono)
        .unwrap_or(src.opened.mono)
}

/// Bytes (data and gaps) per direction in `items`.
pub(crate) fn positions(items: &[TranscriptItem]) -> [u64; 2] {
    let mut pos = [0u64; 2];
    for item in items {
        let (dir, n) = match item {
            TranscriptItem::Data { dir, data, .. } => (*dir, data.len() as u64),
            TranscriptItem::Gap { dir, len } => (*dir, *len),
            _ => continue,
        };
        if let Some(p) = pos.get_mut(dir.index()) {
            *p = p.saturating_add(n);
        }
    }
    pos
}
