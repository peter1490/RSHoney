//! `DUMP` payloads: a value in the RDB format (its type byte and content), the RDB version
//! (two bytes, little-endian) and the CRC-64 of everything before it; and the reading of one
//! for `RESTORE`.
//!
//! The payload of a `RESTORE` is attacker input. Everything read from it is bounds checked,
//! what it expands to is limited by a byte budget, and what cannot be held is refused.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use bytes::Bytes;

use crate::hash_value::HashValue;
use crate::keyspace::Stored;
use crate::rdb::{Encoding, Writer, crc64, listpack, serialised};
use crate::stream_data::{Consumer, Group, Node, Pending, Stream};
use crate::values::{Score, StreamId, ZSet};

/// The RDB types read and written here.
mod kind {
    pub(super) const STRING: u8 = 0;
    pub(super) const LIST: u8 = 1;
    pub(super) const SET: u8 = 2;
    pub(super) const ZSET: u8 = 3;
    pub(super) const HASH: u8 = 4;
    pub(super) const ZSET_2: u8 = 5;
    pub(super) const HASH_ZIPMAP: u8 = 9;
    pub(super) const LIST_ZIPLIST: u8 = 10;
    pub(super) const SET_INTSET: u8 = 11;
    pub(super) const ZSET_ZIPLIST: u8 = 12;
    pub(super) const HASH_ZIPLIST: u8 = 13;
    pub(super) const LIST_QUICKLIST: u8 = 14;
    pub(super) const STREAM_LISTPACKS: u8 = 15;
    pub(super) const HASH_LISTPACK: u8 = 16;
    pub(super) const ZSET_LISTPACK: u8 = 17;
    pub(super) const LIST_QUICKLIST_2: u8 = 18;
    pub(super) const STREAM_LISTPACKS_2: u8 = 19;
    pub(super) const SET_LISTPACK: u8 = 20;
    pub(super) const STREAM_LISTPACKS_3: u8 = 21;
    pub(super) const HASH_METADATA: u8 = 24;
    pub(super) const HASH_LISTPACK_EX: u8 = 25;
    pub(super) const STREAM_LISTPACKS_4: u8 = 26;
    pub(super) const STREAM_LISTPACKS_5: u8 = 27;
}

/// Bytes after the value: version and checksum.
const FOOTER: usize = 10;

/// What a payload is written with.
pub(crate) struct DumpSettings {
    /// Compact encodings and string compression, as the server's settings have them.
    pub(crate) encoding: Encoding,
    /// Listpack limits of a sorted set: members and member length.
    pub(crate) zset: Option<(usize, usize)>,
    /// RDB version of the footer.
    pub(crate) version: u16,
    /// `stream-idmp-duration` and `stream-idmp-maxsize`, written with every stream.
    pub(crate) idmp: (u64, u64),
}

/// The `DUMP` payload of `value`.
pub(crate) fn payload(value: &Stored, settings: &DumpSettings) -> Vec<u8> {
    let mut out = serialised(settings.encoding.lzf, |w| match value {
        Stored::Stream(s) => write_stream(w, s, settings.idmp),
        _ => {
            w.value(&settings.encoding, settings.zset, value);
        }
    });
    out.extend_from_slice(&settings.version.to_le_bytes());
    let crc = crc64(0, &out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// Whether the footer is one the server takes: a version it reads, and the checksum of the
/// content (or zero, which is not checked).
pub(crate) fn footer_checks(payload: &[u8], version: u16) -> bool {
    let Some(at) = payload.len().checked_sub(FOOTER) else {
        return false;
    };
    let Some((body, footer)) = payload.split_at_checked(at) else {
        return false;
    };
    let (Some(v), Some(crc)) = (footer.get(..2), footer.get(2..)) else {
        return false;
    };
    let Ok(v) = <[u8; 2]>::try_from(v) else {
        return false;
    };
    let Ok(crc) = <[u8; 8]>::try_from(crc) else {
        return false;
    };
    let crc = u64::from_le_bytes(crc);
    u16::from_le_bytes(v) <= version && (crc == 0 || crc == crc64(crc64(0, body), &v))
}

fn u64_of(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn raw_id(id: StreamId) -> [u8; 16] {
    let mut out = [0u8; 16];
    let (ms, seq) = out.split_at_mut(8);
    ms.copy_from_slice(&id.ms.to_be_bytes());
    seq.copy_from_slice(&id.seq.to_be_bytes());
    out
}

/// A time of a consumer or entry, `-1` for none.
fn time_bytes(t: Option<u64>) -> [u8; 8] {
    t.unwrap_or(u64::MAX).to_le_bytes()
}

/// The bytes of the listpack of each node of a stream.
pub(crate) fn node_sizes(s: &Stream) -> Vec<usize> {
    let mut sizes = Vec::with_capacity(s.nodes.len());
    let mut nodes = s.nodes.iter().peekable();
    while let Some(node) = nodes.next() {
        let end = nodes.peek().map_or(std::ops::Bound::Unbounded, |n| {
            std::ops::Bound::Excluded(n.master)
        });
        let entries: Vec<(StreamId, &Vec<(Bytes, Bytes)>)> = s
            .entries
            .range((std::ops::Bound::Included(node.master), end))
            .map(|(id, f)| (*id, f))
            .collect();
        sizes.push(node_listpack(node, &entries).len());
    }
    sizes
}

/// The listpack of one node: a master entry naming the fields of its first entry, then each
/// entry as the difference of its identifier from the node's.
fn node_listpack(node: &Node, entries: &[(StreamId, &Vec<(Bytes, Bytes)>)]) -> Vec<u8> {
    let number = |n: i64| n.to_string().into_bytes();
    let mut items: Vec<Vec<u8>> = vec![
        number(i64::try_from(entries.len()).unwrap_or(i64::MAX)),
        number(0),
        number(i64::try_from(node.fields.len()).unwrap_or(i64::MAX)),
    ];
    items.extend(node.fields.iter().map(|f| f.to_vec()));
    items.push(number(0));
    for (id, fields) in entries {
        let same = fields.len() == node.fields.len()
            && fields.iter().zip(&node.fields).all(|((f, _), m)| f == m);
        // Flag 2: the fields are the master's.
        items.push(number(if same { 2 } else { 0 }));
        items.push(number(id.ms.wrapping_sub(node.master.ms).cast_signed()));
        items.push(number(id.seq.wrapping_sub(node.master.seq).cast_signed()));
        let n = i64::try_from(fields.len()).unwrap_or(i64::MAX);
        if same {
            items.extend(fields.iter().map(|(_, v)| v.to_vec()));
            items.push(number(n.saturating_add(3)));
        } else {
            items.push(number(n));
            for (f, v) in *fields {
                items.push(f.to_vec());
                items.push(v.to_vec());
            }
            items.push(number(n.saturating_mul(2).saturating_add(4)));
        }
    }
    listpack(items.iter().map(Vec::as_slice))
}

fn write_stream(w: &mut Writer<'_, '_>, s: &Stream, idmp: (u64, u64)) {
    w.raw(&[kind::STREAM_LISTPACKS_5]);
    w.len(u64_of(s.nodes.len()));
    let mut nodes = s.nodes.iter().peekable();
    while let Some(node) = nodes.next() {
        let end = nodes.peek().map_or(std::ops::Bound::Unbounded, |n| {
            std::ops::Bound::Excluded(n.master)
        });
        let entries: Vec<(StreamId, &Vec<(Bytes, Bytes)>)> = s
            .entries
            .range((std::ops::Bound::Included(node.master), end))
            .map(|(id, f)| (*id, f))
            .collect();
        w.string(&raw_id(node.master));
        w.string(&node_listpack(node, &entries));
    }
    let id = |w: &mut Writer<'_, '_>, id: StreamId| {
        w.len(id.ms);
        w.len(id.seq);
    };
    w.len(u64_of(s.len()));
    id(w, s.last_id);
    id(w, s.first_id());
    id(w, s.max_deleted);
    w.len(s.entries_added);
    w.len(u64_of(s.groups.len()));
    for g in &s.groups {
        w.string(&g.name);
        id(w, g.last_id);
        w.len(g.entries_read.unwrap_or(u64::MAX));
        w.len(u64_of(g.pending.len()));
        for (entry, p) in &g.pending {
            w.raw(&raw_id(*entry));
            w.raw(&time_bytes(Some(p.delivered_ms)));
            w.len(p.count);
        }
        w.len(u64_of(g.consumers.len()));
        for (name, c) in &g.consumers {
            w.string(name);
            w.raw(&time_bytes(Some(c.seen_ms)));
            w.raw(&time_bytes(c.active_ms));
            w.len(u64_of(c.pending.len()));
            for entry in &c.pending {
                w.raw(&raw_id(*entry));
            }
        }
        // Entries given back unacknowledged: the engine keeps none.
        w.len(0);
    }
    // Idempotence settings and counters: no producer is tracked.
    w.len(idmp.0);
    w.len(idmp.1);
    for _ in 0..3 {
        w.len(0);
    }
}

/// Why a payload is not loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LoadError {
    /// Not a value: the server calls it bad data.
    Bad,
    /// A type the server reads and the engine does not (the old zipped encodings).
    Unsupported,
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
    /// Bytes the strings of the payload may still expand to.
    budget: usize,
}

type Loaded<T> = Result<T, LoadError>;

/// An entry of a payload of `FUNCTION DUMP`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FunctionEntry {
    /// The code of a library.
    Library(Bytes),
    /// The format of the versions before functions were released.
    PreGa,
    /// Something else than a library.
    NotFunction,
    /// A library that cannot be read.
    Broken,
}

/// The entries of a payload whose footer was checked, at most one more than `most`; their
/// code is at most `budget` bytes together. Nothing follows an entry that is no library.
pub(crate) fn function_entries(payload: &[u8], budget: usize, most: usize) -> Vec<FunctionEntry> {
    let body = payload
        .get(..payload.len().saturating_sub(FOOTER))
        .unwrap_or_default();
    let mut r = Reader {
        data: body,
        at: 0,
        budget,
    };
    let mut out = Vec::new();
    while r.at < body.len() && out.len() <= most {
        let entry = match r.byte() {
            Ok(0xf5) => r
                .string()
                .map_or(FunctionEntry::Broken, FunctionEntry::Library),
            Ok(0xf6) => FunctionEntry::PreGa,
            _ => FunctionEntry::NotFunction,
        };
        let last = !matches!(entry, FunctionEntry::Library(_));
        out.push(entry);
        if last {
            break;
        }
    }
    out
}

/// A length, or the code of a specially encoded string.
enum Len {
    Plain(u64),
    Special(u8),
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Loaded<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(LoadError::Bad)?;
        let out = self.data.get(self.at..end).ok_or(LoadError::Bad)?;
        self.at = end;
        Ok(out)
    }

    fn byte(&mut self) -> Loaded<u8> {
        self.take(1)?.first().copied().ok_or(LoadError::Bad)
    }

    fn array<const N: usize>(&mut self) -> Loaded<[u8; N]> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| LoadError::Bad)
    }

    fn encoded_len(&mut self) -> Loaded<Len> {
        let first = self.byte()?;
        Ok(match first >> 6 {
            0 => Len::Plain(u64::from(first & 0x3F)),
            1 => Len::Plain(u64::from(first & 0x3F) << 8 | u64::from(self.byte()?)),
            3 => Len::Special(first & 0x3F),
            _ => match first {
                0x80 => Len::Plain(u64::from(u32::from_be_bytes(self.array()?))),
                0x81 => Len::Plain(u64::from_be_bytes(self.array()?)),
                _ => return Err(LoadError::Bad),
            },
        })
    }

    fn len(&mut self) -> Loaded<u64> {
        match self.encoded_len()? {
            Len::Plain(n) => Ok(n),
            Len::Special(_) => Err(LoadError::Bad),
        }
    }

    /// A number of elements, each of which takes at least a byte of what is left.
    fn count(&mut self) -> Loaded<usize> {
        let n = usize::try_from(self.len()?).map_err(|_| LoadError::Bad)?;
        if n > self.data.len().saturating_sub(self.at) {
            return Err(LoadError::Bad);
        }
        Ok(n)
    }

    fn spend(&mut self, n: usize) -> Loaded<()> {
        self.budget = self.budget.checked_sub(n).ok_or(LoadError::Bad)?;
        Ok(())
    }

    fn string(&mut self) -> Loaded<Bytes> {
        let out = match self.encoded_len()? {
            Len::Plain(n) => {
                let n = usize::try_from(n).map_err(|_| LoadError::Bad)?;
                Bytes::copy_from_slice(self.take(n)?)
            }
            Len::Special(0) => Bytes::from(i8::from_le_bytes(self.array()?).to_string()),
            Len::Special(1) => Bytes::from(i16::from_le_bytes(self.array()?).to_string()),
            Len::Special(2) => Bytes::from(i32::from_le_bytes(self.array()?).to_string()),
            Len::Special(3) => {
                let packed = usize::try_from(self.len()?).map_err(|_| LoadError::Bad)?;
                let full = usize::try_from(self.len()?).map_err(|_| LoadError::Bad)?;
                if full > self.budget {
                    return Err(LoadError::Bad);
                }
                Bytes::from(lzf_expand(self.take(packed)?, full).ok_or(LoadError::Bad)?)
            }
            Len::Special(_) => return Err(LoadError::Bad),
        };
        self.spend(out.len().saturating_add(16))?;
        Ok(out)
    }

    fn listpack_string(&mut self) -> Loaded<Vec<Bytes>> {
        let s = self.string()?;
        let items = listpack_items(&s).ok_or(LoadError::Bad)?;
        self.spend(items.iter().map(|i| i.len().saturating_add(16)).sum())?;
        Ok(items)
    }

    fn id(&mut self) -> Loaded<StreamId> {
        Ok(StreamId {
            ms: self.len()?,
            seq: self.len()?,
        })
    }

    fn raw_id(&mut self) -> Loaded<StreamId> {
        Ok(StreamId {
            ms: u64::from_be_bytes(self.array()?),
            seq: u64::from_be_bytes(self.array()?),
        })
    }

    fn time(&mut self) -> Loaded<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }
}

/// LZF data expanded to exactly `full` bytes.
fn lzf_expand(data: &[u8], full: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut at = 0usize;
    while at < data.len() {
        let control = usize::from(*data.get(at)?);
        at = at.checked_add(1)?;
        if control < 32 {
            // A run of literals.
            let end = at.checked_add(control.checked_add(1)?)?;
            out.extend_from_slice(data.get(at..end)?);
            at = end;
        } else {
            let mut length = control >> 5;
            if length == 7 {
                length = length.checked_add(usize::from(*data.get(at)?))?;
                at = at.checked_add(1)?;
            }
            let distance = ((control & 0x1F) << 8).checked_add(usize::from(*data.get(at)?))?;
            at = at.checked_add(1)?;
            let mut from = out.len().checked_sub(distance.checked_add(1)?)?;
            for _ in 0..length.checked_add(2)? {
                let b = *out.get(from)?;
                out.push(b);
                from = from.checked_add(1)?;
            }
        }
        if out.len() > full {
            return None;
        }
    }
    (out.len() == full).then_some(out)
}

/// The entries of a listpack, integers as their decimal text.
fn listpack_items(lp: &[u8]) -> Option<Vec<Bytes>> {
    let total = u32::from_le_bytes(<[u8; 4]>::try_from(lp.get(..4)?).ok()?);
    let count = u16::from_le_bytes(<[u8; 2]>::try_from(lp.get(4..6)?).ok()?);
    if usize::try_from(total).ok()? != lp.len() || lp.len() < 7 || lp.last() != Some(&0xFF) {
        return None;
    }
    let end = lp.len().checked_sub(1)?;
    let mut at = 6usize;
    let mut out = Vec::new();
    let slice = |from: usize, len: usize| lp.get(from..from.checked_add(len)?);
    let number = |v: i64| Bytes::from(v.to_string());
    // A two's complement number of `bits` bits.
    let signed = |v: u64, bits: u32| {
        let shift = 64u32.saturating_sub(bits);
        (v << shift).cast_signed() >> shift
    };
    while at < end {
        let b = *lp.get(at)?;
        let (item, used) = if b & 0x80 == 0 {
            (number(i64::from(b)), 1)
        } else if b & 0xC0 == 0x80 {
            let len = usize::from(b & 0x3F);
            (
                Bytes::copy_from_slice(slice(at.checked_add(1)?, len)?),
                len.checked_add(1)?,
            )
        } else if b & 0xE0 == 0xC0 {
            let low = *lp.get(at.checked_add(1)?)?;
            let v = u64::from(b & 0x1F) << 8 | u64::from(low);
            (number(signed(v, 13)), 2)
        } else if b & 0xF0 == 0xE0 {
            let low = *lp.get(at.checked_add(1)?)?;
            let len = usize::from(b & 0x0F) << 8 | usize::from(low);
            (
                Bytes::copy_from_slice(slice(at.checked_add(2)?, len)?),
                len.checked_add(2)?,
            )
        } else if b == 0xF0 {
            let len = u32::from_le_bytes(<[u8; 4]>::try_from(slice(at.checked_add(1)?, 4)?).ok()?);
            let len = usize::try_from(len).ok()?;
            (
                Bytes::copy_from_slice(slice(at.checked_add(5)?, len)?),
                len.checked_add(5)?,
            )
        } else {
            let width = match b {
                0xF1 => 2,
                0xF2 => 3,
                0xF3 => 4,
                0xF4 => 8,
                _ => return None,
            };
            let raw = slice(at.checked_add(1)?, width)?;
            let v = raw
                .iter()
                .rev()
                .fold(0u64, |v, &byte| v << 8 | u64::from(byte));
            let bits = u32::try_from(width).ok()?.checked_mul(8)?;
            (number(signed(v, bits)), width.checked_add(1)?)
        };
        // The entry is followed by its length, for reading backwards.
        let back = match used {
            0..=127 => 1,
            128..=16_382 => 2,
            16_383..=2_097_150 => 3,
            2_097_151..=268_435_454 => 4,
            _ => 5,
        };
        at = at.checked_add(used)?.checked_add(back)?;
        if at > end {
            return None;
        }
        out.push(item);
    }
    (count == u16::MAX || usize::from(count) == out.len()).then_some(out)
}

fn intset_items(data: &[u8]) -> Option<Vec<Bytes>> {
    let width = u32::from_le_bytes(<[u8; 4]>::try_from(data.get(..4)?).ok()?);
    let count = u32::from_le_bytes(<[u8; 4]>::try_from(data.get(4..8)?).ok()?);
    let width = usize::try_from(width)
        .ok()
        .filter(|w| matches!(w, 2 | 4 | 8))?;
    let body = data.get(8..)?;
    if usize::try_from(count).ok()?.checked_mul(width)? != body.len() {
        return None;
    }
    Some(
        body.chunks_exact(width)
            .map(|raw| {
                let v = raw
                    .iter()
                    .rev()
                    .fold(0u64, |v, &byte| v << 8 | u64::from(byte));
                let shift = 64 - u32::try_from(width).unwrap_or(8) * 8;
                Bytes::from(((v << shift).cast_signed() >> shift).to_string())
            })
            .collect(),
    )
}

fn integer<T: std::str::FromStr>(b: &[u8]) -> Loaded<T> {
    std::str::from_utf8(b)
        .ok()
        .and_then(|t| t.parse().ok())
        .ok_or(LoadError::Bad)
}

/// Members in the order given, each once.
fn distinct(members: Vec<Bytes>) -> Vec<Bytes> {
    let mut seen = HashSet::new();
    members
        .into_iter()
        .filter(|m| seen.insert(m.clone()))
        .collect()
}

fn not_empty<T>(v: Vec<T>) -> Loaded<Vec<T>> {
    if v.is_empty() {
        Err(LoadError::Bad)
    } else {
        Ok(v)
    }
}

fn member(z: &mut ZSet, m: Bytes, score: f64, unique: bool) -> Loaded<()> {
    let score = Score::new(score).ok_or(LoadError::Bad)?;
    if !z.insert(m, score) && unique {
        return Err(LoadError::Bad);
    }
    Ok(())
}

/// The score a compact sorted set spells; text that is no number reads as zero.
fn score_of(text: &[u8]) -> f64 {
    std::str::from_utf8(text)
        .ok()
        .and_then(|t| t.parse::<f64>().ok())
        .filter(|v| !v.is_nan())
        .unwrap_or(0.0)
}

fn pairs(items: Vec<Bytes>) -> Loaded<Vec<(Bytes, Bytes)>> {
    if items.is_empty() || !items.len().is_multiple_of(2) {
        return Err(LoadError::Bad);
    }
    let mut items = items.into_iter();
    let mut out = Vec::new();
    while let (Some(a), Some(b)) = (items.next(), items.next()) {
        out.push((a, b));
    }
    Ok(out)
}

fn zset(r: &mut Reader<'_>, kind: u8) -> Loaded<Stored> {
    let mut z = ZSet::default();
    if kind == kind::ZSET_LISTPACK {
        for (m, score) in pairs(r.listpack_string()?)? {
            member(&mut z, m, score_of(&score), false)?;
        }
        return Ok(Stored::ZSet(z));
    }
    let n = r.count()?;
    for _ in 0..n {
        let m = r.string()?;
        let score = if kind == kind::ZSET_2 {
            f64::from_le_bytes(r.array()?)
        } else {
            // A length and the digits; three lengths stand for what has none.
            match r.byte()? {
                253 => f64::NAN,
                254 => f64::INFINITY,
                255 => f64::NEG_INFINITY,
                len => integer(r.take(usize::from(len))?)?,
            }
        };
        member(&mut z, m, score, true)?;
    }
    if z.is_empty() {
        return Err(LoadError::Bad);
    }
    Ok(Stored::ZSet(z))
}

fn hash(r: &mut Reader<'_>, kind: u8) -> Loaded<Stored> {
    let mut times: Vec<(usize, u64)> = Vec::new();
    let fields = match kind {
        kind::HASH_LISTPACK => pairs(r.listpack_string()?)?,
        kind::HASH_LISTPACK_EX => {
            r.take(8)?;
            let items = r.listpack_string()?;
            if items.is_empty() || !items.len().is_multiple_of(3) {
                return Err(LoadError::Bad);
            }
            let mut fields = Vec::new();
            let mut items = items.into_iter();
            while let (Some(f), Some(v), Some(t)) = (items.next(), items.next(), items.next()) {
                let t: u64 = integer(&t)?;
                if t != 0 {
                    times.push((fields.len(), t));
                }
                fields.push((f, v));
            }
            fields
        }
        _ => {
            let first = if kind == kind::HASH_METADATA {
                r.time()?
            } else {
                0
            };
            let n = r.count()?;
            let mut fields = Vec::new();
            for _ in 0..n {
                let time = if kind == kind::HASH_METADATA {
                    r.len()?
                } else {
                    0
                };
                if time != 0 {
                    let at = first.checked_add(time - 1).ok_or(LoadError::Bad)?;
                    times.push((fields.len(), at));
                }
                fields.push((r.string()?, r.string()?));
            }
            not_empty(fields)?
        }
    };
    let mut h = HashValue::from(fields);
    if kind == kind::HASH_LISTPACK_EX || kind == kind::HASH_METADATA {
        h.keep_times();
    }
    for (i, at) in times {
        h.set_expiry(i, Some(at), false);
    }
    Ok(Stored::Hash(h))
}

/// The entries of one node, added to `s`.
fn node(r: &mut Reader<'_>, s: &mut Stream) -> Loaded<()> {
    let key = r.string()?;
    let (ms, seq) = key.split_at_checked(8).ok_or(LoadError::Bad)?;
    let master = StreamId {
        ms: u64::from_be_bytes(ms.try_into().map_err(|_| LoadError::Bad)?),
        seq: u64::from_be_bytes(seq.try_into().map_err(|_| LoadError::Bad)?),
    };
    if s.nodes.back().is_some_and(|n| n.master >= master) {
        return Err(LoadError::Bad);
    }
    let bytes = u64_of(r.data.len().saturating_sub(r.at));
    let items = r.listpack_string()?;
    let mut items = items.into_iter();
    let mut next = || items.next().ok_or(LoadError::Bad);
    let live: u64 = integer(&next()?)?;
    let deleted: u64 = integer(&next()?)?;
    let names: usize = integer(&next()?)?;
    let mut fields = Vec::new();
    for _ in 0..names {
        fields.push(next()?);
    }
    if integer::<i64>(&next()?)? != 0 {
        return Err(LoadError::Bad);
    }
    let all = live.checked_add(deleted).ok_or(LoadError::Bad)?;
    let mut kept = 0u64;
    for _ in 0..all {
        let flags: u8 = integer(&next()?)?;
        let ms: i64 = integer(&next()?)?;
        let seq: i64 = integer(&next()?)?;
        let id = StreamId {
            ms: master.ms.wrapping_add(ms.cast_unsigned()),
            seq: master.seq.wrapping_add(seq.cast_unsigned()),
        };
        let mut entry = Vec::new();
        if flags & 2 != 0 {
            for f in &fields {
                entry.push((f.clone(), next()?));
            }
        } else {
            let n: usize = integer(&next()?)?;
            for _ in 0..n {
                entry.push((next()?, next()?));
            }
        }
        next()?;
        // Flag 1: deleted.
        if flags & 1 == 0 {
            let last = s.entries.keys().next_back();
            if entry.is_empty() || id < master || last.is_some_and(|&l| l >= id) {
                return Err(LoadError::Bad);
            }
            s.entries.insert(id, entry);
            kept = kept.saturating_add(1);
        }
    }
    if kept != live || live == 0 {
        return Err(LoadError::Bad);
    }
    s.nodes.push_back(Node {
        master,
        live,
        all,
        bytes: bytes.saturating_sub(u64_of(r.data.len().saturating_sub(r.at))),
        fields,
    });
    Ok(())
}

fn stream(r: &mut Reader<'_>, kind: u8) -> Loaded<Stored> {
    let mut s = Stream::default();
    let nodes = r.count()?;
    for _ in 0..nodes {
        node(r, &mut s)?;
    }
    if r.len()? != u64_of(s.len()) {
        return Err(LoadError::Bad);
    }
    s.last_id = r.id()?;
    if s.entries.keys().next_back().is_some_and(|&l| l > s.last_id) {
        return Err(LoadError::Bad);
    }
    let newer = kind >= kind::STREAM_LISTPACKS_2;
    if newer {
        // The first identifier follows from the entries.
        r.id()?;
        s.max_deleted = r.id()?;
        s.entries_added = r.len()?;
    } else {
        s.entries_added = u64_of(s.len());
    }
    let groups = r.count()?;
    let mut names = BTreeSet::new();
    for _ in 0..groups {
        let name = r.string()?;
        if !names.insert(name.clone()) {
            return Err(LoadError::Bad);
        }
        let last_id = r.id()?;
        let read = if newer { r.len()? } else { u64::MAX };
        let mut g = Group::new(name, last_id, (read != u64::MAX).then_some(read));
        let mut pending: BTreeMap<StreamId, (u64, u64)> = BTreeMap::new();
        for _ in 0..r.count()? {
            let id = r.raw_id()?;
            let delivered = r.time()?;
            let count = r.len()?;
            r.spend(crate::stream_data::PENDING_BYTES)?;
            if pending.insert(id, (delivered, count)).is_some() {
                return Err(LoadError::Bad);
            }
        }
        for _ in 0..r.count()? {
            let name = r.string()?;
            let mut consumer = Consumer {
                seen_ms: r.time()?,
                ..Consumer::default()
            };
            if kind >= kind::STREAM_LISTPACKS_3 {
                let active = r.time()?;
                consumer.active_ms = (active != u64::MAX).then_some(active);
            }
            for _ in 0..r.count()? {
                let id = r.raw_id()?;
                // Every pending entry of a consumer is one of the group, and of no other.
                let (delivered_ms, count) = pending.remove(&id).ok_or(LoadError::Bad)?;
                consumer.pending.insert(id);
                g.pending.insert(
                    id,
                    Pending {
                        consumer: name.clone(),
                        delivered_ms,
                        count,
                    },
                );
            }
            if g.consumers.insert(name, consumer).is_some() {
                return Err(LoadError::Bad);
            }
        }
        if !pending.is_empty() {
            return Err(LoadError::Bad);
        }
        if kind == kind::STREAM_LISTPACKS_5 && r.len()? != 0 {
            // Entries given back unacknowledged are not held.
            return Err(LoadError::Unsupported);
        }
        s.groups.push(g);
    }
    if kind == kind::STREAM_LISTPACKS_5 {
        r.len()?;
        r.len()?;
        if r.len()? != 0 {
            // Tracked producers are not held.
            return Err(LoadError::Unsupported);
        }
        r.len()?;
        r.len()?;
    }
    Ok(Stored::Stream(s))
}

/// The value of a payload whose footer checks. What follows the value is not looked at.
/// `budget` is the most bytes the value's strings may take.
pub(crate) fn load(payload: &[u8], budget: usize) -> Loaded<Stored> {
    let mut r = Reader {
        data: payload,
        at: 0,
        budget,
    };
    let kind = r.byte()?;
    Ok(match kind {
        kind::STRING => Stored::Str(r.string()?),
        kind::LIST => {
            let mut items = VecDeque::new();
            for _ in 0..r.count()? {
                items.push_back(r.string()?);
            }
            if items.is_empty() {
                return Err(LoadError::Bad);
            }
            Stored::List(items)
        }
        kind::LIST_QUICKLIST_2 => {
            let mut items = VecDeque::new();
            for _ in 0..r.count()? {
                match r.len()? {
                    1 => items.push_back(r.string()?),
                    2 => items.extend(not_empty(r.listpack_string()?)?),
                    _ => return Err(LoadError::Bad),
                }
            }
            if items.is_empty() {
                return Err(LoadError::Bad);
            }
            Stored::List(items)
        }
        kind::SET => {
            let mut members = Vec::new();
            for _ in 0..r.count()? {
                members.push(r.string()?);
            }
            let n = members.len();
            let members = distinct(not_empty(members)?);
            if members.len() != n {
                return Err(LoadError::Bad);
            }
            Stored::Set(members)
        }
        kind::SET_INTSET => {
            let data = r.string()?;
            let items = intset_items(&data).ok_or(LoadError::Bad)?;
            Stored::Set(distinct(not_empty(items)?))
        }
        kind::SET_LISTPACK => Stored::Set(distinct(not_empty(r.listpack_string()?)?)),
        kind::ZSET | kind::ZSET_2 | kind::ZSET_LISTPACK => zset(&mut r, kind)?,
        kind::HASH | kind::HASH_LISTPACK | kind::HASH_LISTPACK_EX | kind::HASH_METADATA => {
            hash(&mut r, kind)?
        }
        kind::STREAM_LISTPACKS
        | kind::STREAM_LISTPACKS_2
        | kind::STREAM_LISTPACKS_3
        | kind::STREAM_LISTPACKS_5 => stream(&mut r, kind)?,
        kind::HASH_ZIPMAP
        | kind::LIST_ZIPLIST
        | kind::ZSET_ZIPLIST
        | kind::HASH_ZIPLIST
        | kind::LIST_QUICKLIST
        | kind::STREAM_LISTPACKS_4 => return Err(LoadError::Unsupported),
        _ => return Err(LoadError::Bad),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        #[test]
        fn arbitrary_bytes_never_panic(
            kind in 0u8..32,
            body in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            let mut payload = vec![kind];
            payload.extend(body);
            let _ = load(&payload, 1 << 16);
            let _ = footer_checks(&payload, 17);
            let _ = listpack_items(&payload);
            let _ = lzf_expand(&payload, 64);
            let _ = intset_items(&payload);
        }

        /// The entries of a `FUNCTION RESTORE` payload, each within the budget and no more
        /// of them than asked for but one.
        #[test]
        fn arbitrary_bytes_are_read_as_libraries(
            body in proptest::collection::vec(prop_oneof![Just(0xf5u8), Just(0xc3u8), any::<u8>()], 0..300),
            budget in 0usize..4096,
        ) {
            let entries = function_entries(&body, budget, 4);
            prop_assert!(entries.len() <= 5);
            let held: usize = entries
                .iter()
                .map(|e| match e {
                    FunctionEntry::Library(code) => code.len(),
                    _ => 0,
                })
                .sum();
            prop_assert!(held <= budget);
        }

        #[test]
        fn a_listpack_is_read_back(items in proptest::collection::vec(
            proptest::collection::vec(any::<u8>(), 0..80), 0..20)
        ) {
            let lp = listpack(items.iter().map(Vec::as_slice));
            let back = listpack_items(&lp).expect("own listpack");
            prop_assert_eq!(back.iter().map(|b| b.to_vec()).collect::<Vec<_>>(), items);
        }

        #[test]
        fn numbers_in_a_listpack_are_read_back(values in proptest::collection::vec(any::<i64>(), 0..20)) {
            let text: Vec<String> = values.iter().map(i64::to_string).collect();
            let lp = listpack(text.iter().map(|t| t.as_bytes()));
            let back = listpack_items(&lp).expect("own listpack");
            prop_assert_eq!(back.len(), text.len());
            for (b, t) in back.iter().zip(&text) {
                prop_assert_eq!(b.as_ref(), t.as_bytes());
            }
        }
    }
}
