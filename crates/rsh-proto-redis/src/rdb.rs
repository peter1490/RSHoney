//! Would-be persistence content and replication payloads: the keyspace a client sees,
//! serialised as an RDB dump.
//!
//! Layout (the public RDB format): `REDIS` and four version digits, auxiliary fields (`0xFA`),
//! then per database `0xFE` select, `0xFB` sizes, and each key with an optional `0xFC`
//! millisecond expiry and a type byte, then `0xFF` and an eight-byte little-endian CRC-64
//! (Jones polynomial) or eight zero bytes. Strings that are canonical decimal integers use the
//! 8/16/32-bit integer encodings.
//!
//! [`write`] uses the generic types (0 string, 1 list, 2 set, 4 hash) and no compression.
//! [`write_encoded`] can use the compact types a server writes for small values (16 hash
//! listpack, 11 intset, 20 set listpack, 18 quicklist of listpacks) and LZF-compress strings
//! longer than 20 bytes when that saves at least four bytes. The content is produced in
//! chunks and never written to the host.

use bytes::Bytes;

use crate::keyspace::{Entry, Slot, Stored};
use crate::values::{ZSet, format_score};

const fn crc_table() -> [u64; 256] {
    // Reflected form of the Jones polynomial 0xad93d23594c935a9.
    const POLY: u64 = 0x95ac_9329_ac4b_c9b5;
    let mut t = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u64;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 { (c >> 1) ^ POLY } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static CRC_TABLE: [u64; 256] = crc_table();

/// CRC-64 (Jones polynomial, reflected, initial value `crc`).
pub fn crc64(mut crc: u64, data: &[u8]) -> u64 {
    for &b in data {
        let idx = usize::from((crc as u8) ^ b);
        crc = CRC_TABLE.get(idx).copied().unwrap_or(0) ^ (crc >> 8);
    }
    crc
}

/// Whether the trailing CRC-64 of a `DUMP` payload matches its content.
pub(crate) fn payload_checks(payload: &[u8]) -> bool {
    let Some(at) = payload.len().checked_sub(8).filter(|&at| at >= 2) else {
        return false;
    };
    let (body, crc) = payload.split_at(at);
    crc64(0, body).to_le_bytes() == crc
}

/// Header fields of the dump.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RdbHeader {
    /// Four ASCII digits.
    pub version: String,
    /// Auxiliary fields, in order.
    pub aux: Vec<(String, String)>,
    /// Write the CRC-64 trailer (otherwise zeros).
    pub checksum: bool,
}

/// Encodings of [`write_encoded`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Encoding {
    /// Compact encodings with these thresholds; `None`: generic types only.
    pub compact: Option<CompactLimits>,
    /// LZF-compress strings longer than 20 bytes when that saves at least four bytes.
    pub lzf: bool,
}

/// Thresholds of the compact encodings (a server's `*-max-*` settings).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactLimits {
    /// Most fields of a listpack hash.
    pub hash_max_entries: usize,
    /// Longest field or value of a listpack hash.
    pub hash_max_value: usize,
    /// Most members of an intset.
    pub set_max_intset_entries: usize,
    /// Most members of a listpack set.
    pub set_max_listpack_entries: usize,
    /// Longest member of a listpack set.
    pub set_max_listpack_value: usize,
    /// Quicklist node fill: entries per node if positive; if negative, a node holds at most
    /// 4 KiB × 2^(−n−1) bytes (−1: 4 KiB … −5: 64 KiB).
    pub list_max_listpack_size: i64,
}

struct Out<'a> {
    sink: &'a mut dyn FnMut(&[u8]),
    buf: Vec<u8>,
    crc: u64,
    lzf: bool,
}

impl Out<'_> {
    fn bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
        if self.buf.len() >= 16 * 1024 {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if !self.buf.is_empty() {
            self.crc = crc64(self.crc, &self.buf);
            (self.sink)(&self.buf);
            self.buf.clear();
        }
    }

    fn len(&mut self, n: u64) {
        if n < 64 {
            self.bytes(&[n as u8]);
        } else if n < 16384 {
            self.bytes(&[0x40 | (n >> 8) as u8, n as u8]);
        } else if let Ok(n32) = u32::try_from(n) {
            self.bytes(&[0x80]);
            self.bytes(&n32.to_be_bytes());
        } else {
            self.bytes(&[0x81]);
            self.bytes(&n.to_be_bytes());
        }
    }

    fn usize_len(&mut self, n: usize) {
        self.len(u64::try_from(n).unwrap_or(u64::MAX));
    }

    fn string(&mut self, s: &[u8]) {
        if self.lzf && s.len() > 20 && self.lzf_string(s) {
            return;
        }
        self.plain_string(s);
    }

    /// LZF-encoded string (`0xC3`, compressed length, original length, data), when the
    /// compressed form is at least four bytes shorter.
    fn lzf_string(&mut self, s: &[u8]) -> bool {
        if canonical_int(s).is_some() {
            return false;
        }
        let Some(c) = lzf_compress(s, s.len().saturating_sub(4)) else {
            return false;
        };
        self.bytes(&[0xC3]);
        self.usize_len(c.len());
        self.usize_len(s.len());
        self.bytes(&c);
        true
    }

    fn plain_string(&mut self, s: &[u8]) {
        if let Some(v) = canonical_int(s) {
            if let Ok(x) = i8::try_from(v) {
                self.bytes(&[0xC0]);
                self.bytes(&x.to_le_bytes());
                return;
            }
            if let Ok(x) = i16::try_from(v) {
                self.bytes(&[0xC1]);
                self.bytes(&x.to_le_bytes());
                return;
            }
            if let Ok(x) = i32::try_from(v) {
                self.bytes(&[0xC2]);
                self.bytes(&x.to_le_bytes());
                return;
            }
        }
        self.usize_len(s.len());
        self.bytes(s);
    }
}

/// The integer `s` spells, if it spells it canonically (no sign on zero, no leading zeros).
fn canonical_int(s: &[u8]) -> Option<i64> {
    if s.is_empty() || s.len() > 11 {
        return None;
    }
    let text = std::str::from_utf8(s).ok()?;
    let v: i64 = text.parse().ok()?;
    (v.to_string() == text).then_some(v)
}

/// The integer `s` spells as a listpack or intset stores it: strict decimal (no sign on
/// zero, no leading zeros, no `+`), within `i64`.
pub(crate) fn strict_i64(s: &[u8]) -> Option<i64> {
    if s.is_empty() || s.len() > 20 {
        return None;
    }
    let text = std::str::from_utf8(s).ok()?;
    let v: i64 = text.parse().ok()?;
    (v.to_string() == text).then_some(v)
}

/// Appends a listpack entry's back-length (the size of encoding and data).
fn lp_backlen(out: &mut Vec<u8>, l: usize) {
    let l = u64::try_from(l).unwrap_or(u64::MAX);
    if l <= 127 {
        out.push(l as u8);
    } else if l < 16_383 {
        out.extend_from_slice(&[(l >> 7) as u8, ((l & 127) | 128) as u8]);
    } else if l < 2_097_151 {
        out.extend_from_slice(&[
            (l >> 14) as u8,
            (((l >> 7) & 127) | 128) as u8,
            ((l & 127) | 128) as u8,
        ]);
    } else if l < 268_435_455 {
        out.extend_from_slice(&[
            (l >> 21) as u8,
            (((l >> 14) & 127) | 128) as u8,
            (((l >> 7) & 127) | 128) as u8,
            ((l & 127) | 128) as u8,
        ]);
    } else {
        out.extend_from_slice(&[
            (l >> 28) as u8,
            (((l >> 21) & 127) | 128) as u8,
            (((l >> 14) & 127) | 128) as u8,
            (((l >> 7) & 127) | 128) as u8,
            ((l & 127) | 128) as u8,
        ]);
    }
}

/// Appends one listpack entry: an integer encoding when `s` spells one, else a string.
fn lp_entry(out: &mut Vec<u8>, s: &[u8]) {
    let start = out.len();
    if let Some(v) = strict_i64(s) {
        if (0..=127).contains(&v) {
            out.push(v as u8);
        } else if (-4096..=4095).contains(&v) {
            let u = if v < 0 { (1 << 13) + v } else { v };
            out.extend_from_slice(&[((u >> 8) as u8) | 0xC0, u as u8]);
        } else if let Ok(x) = i16::try_from(v) {
            out.push(0xF1);
            out.extend_from_slice(&x.to_le_bytes());
        } else if (-8_388_608..=8_388_607).contains(&v) {
            let u = if v < 0 { (1 << 24) + v } else { v };
            out.extend_from_slice(&[0xF2, u as u8, (u >> 8) as u8, (u >> 16) as u8]);
        } else if let Ok(x) = i32::try_from(v) {
            out.push(0xF3);
            out.extend_from_slice(&x.to_le_bytes());
        } else {
            out.push(0xF4);
            out.extend_from_slice(&v.to_le_bytes());
        }
    } else {
        let len = s.len();
        if len < 64 {
            out.push(0x80 | len as u8);
        } else if len < 4096 {
            out.extend_from_slice(&[0xE0 | (len >> 8) as u8, len as u8]);
        } else {
            out.push(0xF0);
            out.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_le_bytes());
        }
        out.extend_from_slice(s);
    }
    let l = out.len().saturating_sub(start);
    lp_backlen(out, l);
}

/// A listpack of `items`: total bytes (u32), element count (u16), entries, `0xFF`.
pub(crate) fn listpack<'a>(items: impl Iterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut body = Vec::new();
    let mut n = 0usize;
    for it in items {
        lp_entry(&mut body, it);
        n = n.saturating_add(1);
    }
    let total = body.len().saturating_add(7);
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&u32::try_from(total).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(&u16::try_from(n).unwrap_or(u16::MAX).to_le_bytes());
    out.extend_from_slice(&body);
    out.push(0xFF);
    out
}

/// An intset of `values`: element width (u32), count (u32), sorted values.
fn intset(mut values: Vec<i64>) -> Vec<u8> {
    values.sort_unstable();
    values.dedup();
    let width: u32 = if values.iter().any(|v| i32::try_from(*v).is_err()) {
        8
    } else if values.iter().any(|v| i16::try_from(*v).is_err()) {
        4
    } else {
        2
    };
    let mut out = Vec::with_capacity(8 + values.len() * 8);
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(values.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for v in values {
        match width {
            2 => out.extend_from_slice(&(v as i16).to_le_bytes()),
            4 => out.extend_from_slice(&(v as i32).to_le_bytes()),
            _ => out.extend_from_slice(&v.to_le_bytes()),
        }
    }
    out
}

/// The nodes of a list built by pushing at its tail, under `list-max-listpack-size` `fill`:
/// a count limit when positive, else a size class. An element too large for a node is one of
/// its own, held as it is (`true`), not packed.
pub(crate) fn list_nodes<'a>(
    items: impl Iterator<Item = &'a [u8]>,
    fill: i64,
) -> Vec<(bool, Vec<&'a [u8]>)> {
    let (limit, count_limit) = match usize::try_from(fill) {
        Ok(n) if n > 0 => (8192usize, n),
        _ => (
            4096usize << (fill.saturating_neg().clamp(1, 5) - 1),
            usize::MAX,
        ),
    };
    // Bytes of an empty listpack.
    const EMPTY: usize = 7;
    let mut nodes: Vec<(bool, Vec<&[u8]>)> = Vec::new();
    // Bytes of the node being filled; none after an element held by itself.
    let mut open: Option<usize> = None;
    for item in items {
        if item.len() > limit {
            nodes.push((true, vec![item]));
            open = None;
            continue;
        }
        let entry = listpack(std::iter::once(item)).len().saturating_sub(EMPTY);
        // The first node is the listpack the list was converted from, which took elements
        // while its bytes and theirs fitted; later nodes also leave the server's margin.
        let margin = if nodes.len() > 1 { 8 } else { 0 };
        match (open, nodes.last_mut()) {
            (Some(bytes), Some((_, node)))
                if bytes.saturating_add(item.len()).saturating_add(margin) <= limit
                    && node.len() < count_limit =>
            {
                node.push(item);
                open = Some(bytes.saturating_add(entry));
            }
            _ => {
                nodes.push((false, vec![item]));
                open = Some(EMPTY.saturating_add(entry));
            }
        }
    }
    nodes
}

/// A type byte, then the key when the value goes into a dump of the keyspace.
fn head(o: &mut Out<'_>, kind: u8, key: Option<&[u8]>) {
    o.bytes(&[kind]);
    if let Some(key) = key {
        o.string(key);
    }
}

/// Writes a sorted set as a listpack (type 17) of member and score pairs, lowest first, when
/// it has at most `entries` members of at most `value` bytes; false: use type 5.
fn write_zset_compact(
    o: &mut Out<'_>,
    (entries, value): (usize, usize),
    key: Option<&[u8]>,
    z: &ZSet,
) -> bool {
    if z.is_empty() || z.len() > entries || z.longest() > value {
        return false;
    }
    let pairs: Vec<(Bytes, String)> = z
        .iter()
        .map(|(m, score)| (m.clone(), format_score(score)))
        .collect();
    let lp = listpack(
        pairs
            .iter()
            .flat_map(|(m, score)| [&m[..], score.as_bytes()]),
    );
    head(o, 17, key);
    o.string(&lp);
    true
}

/// Writes `key` with a compact type when its value fits one; false: use a generic type.
fn write_compact(o: &mut Out<'_>, c: &CompactLimits, key: Option<&[u8]>, data: &Stored) -> bool {
    match data {
        Stored::Hash(kv) => {
            if kv.is_empty() || !kv.fits(c.hash_max_entries, c.hash_max_value) {
                return false;
            }
            if kv.has_times() {
                // The earliest time, then the pairs each with its time (0: none).
                let times: Vec<String> = kv
                    .iter()
                    .map(|(f, _)| kv.expiry(f).unwrap_or(0).to_string())
                    .collect();
                let lp = listpack(
                    kv.iter()
                        .zip(&times)
                        .flat_map(|((f, v), t)| [&f[..], &v[..], t.as_bytes()]),
                );
                head(o, 25, key);
                o.bytes(&kv.next_expiry().unwrap_or(0).to_le_bytes());
                o.string(&lp);
                return true;
            }
            let lp = listpack(kv.iter().flat_map(|(f, v)| [&f[..], &v[..]]));
            head(o, 16, key);
            o.string(&lp);
            true
        }
        Stored::Set(m) => {
            if m.is_empty() {
                return false;
            }
            let ints: Option<Vec<i64>> = m.iter().map(|x| strict_i64(x)).collect();
            if let Some(ints) = ints
                && m.len() <= c.set_max_intset_entries
            {
                head(o, 11, key);
                o.string(&intset(ints));
                return true;
            }
            if m.len() > c.set_max_listpack_entries
                || m.iter().any(|x| x.len() > c.set_max_listpack_value)
            {
                return false;
            }
            let lp = listpack(m.iter().map(|x| &x[..]));
            head(o, 20, key);
            o.string(&lp);
            true
        }
        Stored::List(items) => {
            if items.is_empty() {
                return false;
            }
            let nodes = list_nodes(items.iter().map(|x| &x[..]), c.list_max_listpack_size);
            head(o, 18, key);
            o.usize_len(nodes.len());
            for (plain, n) in nodes {
                if plain {
                    // Container 1: the element itself.
                    o.len(1);
                    for x in n {
                        o.string(x);
                    }
                } else {
                    // Container 2: a packed listpack node.
                    o.len(2);
                    o.string(&listpack(n.into_iter()));
                }
            }
            true
        }
        Stored::Str(_) | Stored::ZSet(_) | Stored::Stream(_) => false,
    }
}

/// Writes a value: its type byte, `key` if any, and its content, with a compact type when
/// `enc` allows one. False for a stream, which only `DUMP` writes.
fn write_value(
    o: &mut Out<'_>,
    enc: &Encoding,
    zset: Option<(usize, usize)>,
    key: Option<&[u8]>,
    data: &Stored,
) -> bool {
    let compact = match (data, zset) {
        (Stored::ZSet(z), Some(limits)) => write_zset_compact(o, limits, key, z),
        _ => enc
            .compact
            .as_ref()
            .is_some_and(|c| write_compact(o, c, key, data)),
    };
    if compact {
        return true;
    }
    match data {
        Stored::Str(v) => {
            head(o, 0, key);
            o.string(v);
        }
        Stored::List(items) => {
            head(o, 1, key);
            o.usize_len(items.len());
            for x in items {
                o.string(x);
            }
        }
        Stored::Set(items) => {
            head(o, 2, key);
            o.usize_len(items.len());
            for x in items {
                o.string(x);
            }
        }
        Stored::Hash(kv) if kv.expiring() > 0 => {
            // The earliest time, then each field with its time as the distance from it,
            // one added (0: none).
            let first = kv.next_expiry().unwrap_or(0);
            head(o, 24, key);
            o.bytes(&first.to_le_bytes());
            o.usize_len(kv.len());
            for (f, v) in kv.iter() {
                let time = kv
                    .expiry(f)
                    .map_or(0, |t| t.saturating_sub(first).saturating_add(1));
                o.len(time);
                o.string(f);
                o.string(v);
            }
        }
        Stored::Hash(kv) => {
            head(o, 4, key);
            o.usize_len(kv.len());
            for (f, v) in kv.iter() {
                o.string(f);
                o.string(v);
            }
        }
        Stored::ZSet(z) => {
            // Type 5: members from the highest score, each with a binary double.
            head(o, 5, key);
            o.usize_len(z.len());
            for (m, score) in z.iter().rev() {
                o.string(m);
                o.bytes(&score.to_le_bytes());
            }
        }
        Stored::Stream(_) => return false,
    }
    true
}

/// Runs `f` on a writer and returns what it wrote.
pub(crate) fn serialised(lzf: bool, f: impl FnOnce(&mut Writer<'_, '_>)) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut sink = |c: &[u8]| out.extend_from_slice(c);
        let mut o = Out {
            sink: &mut sink,
            buf: Vec::new(),
            crc: 0,
            lzf,
        };
        f(&mut Writer(&mut o));
        o.flush();
    }
    out
}

/// The parts of the RDB format a `DUMP` payload is put together from.
pub(crate) struct Writer<'o, 's>(&'o mut Out<'s>);

impl Writer<'_, '_> {
    pub(crate) fn raw(&mut self, b: &[u8]) {
        self.0.bytes(b);
    }

    pub(crate) fn len(&mut self, n: u64) {
        self.0.len(n);
    }

    pub(crate) fn string(&mut self, s: &[u8]) {
        self.0.string(s);
    }

    /// See [`write_value`].
    pub(crate) fn value(
        &mut self,
        enc: &Encoding,
        zset: Option<(usize, usize)>,
        data: &Stored,
    ) -> bool {
        write_value(self.0, enc, zset, None, data)
    }
}

/// LZF compression of `input` into at most `out_len` bytes (the liblzf format: literal runs
/// of up to 32 bytes, back references of 3 to 264 bytes up to 8 KiB back), `None` when the
/// result would not fit. Matches are found with a 2^16-slot hash table of three-byte
/// prefixes, as liblzf's default ("very fast") configuration does.
pub fn lzf_compress(input: &[u8], out_len: usize) -> Option<Vec<u8>> {
    const HSIZE: usize = 1 << 16;
    const MAX_LIT: usize = 1 << 5;
    const MAX_OFF: usize = 1 << 13;
    const MAX_REF: usize = (1 << 8) + (1 << 3);
    let n = input.len();
    if n == 0 || out_len == 0 {
        return None;
    }
    let at = |i: usize| u32::from(input.get(i).copied().unwrap_or(0));
    let idx = |h: u32| ((h >> 8).wrapping_sub(h.wrapping_mul(5)) as usize) & (HSIZE - 1);
    let mut htab = vec![0usize; HSIZE];
    let mut out: Vec<u8> = Vec::with_capacity(out_len.min(n.saturating_add(n / 32 + 1)));
    // `out` holds a placeholder for the header of the current literal run.
    let mut lit = 0usize;
    out.push(0);
    let mut ip = 0usize;
    let mut hval: u32 = (at(0) << 8) | at(1);
    let close_run = |out: &mut Vec<u8>, lit: usize| {
        let hdr = out.len().saturating_sub(lit).saturating_sub(1);
        if lit == 0 {
            out.pop();
        } else if let Some(b) = out.get_mut(hdr) {
            *b = (lit - 1) as u8;
        }
    };
    while ip.saturating_add(2) < n {
        hval = (hval << 8) | at(ip + 2);
        let slot = idx(hval);
        let r = htab.get(slot).copied().unwrap_or(0);
        if let Some(s) = htab.get_mut(slot) {
            *s = ip;
        }
        let off = ip.wrapping_sub(r).wrapping_sub(1);
        if r > 0
            && r < ip
            && off < MAX_OFF
            && at(r + 2) == at(ip + 2)
            && at(r) == at(ip)
            && at(r + 1) == at(ip + 1)
        {
            let mut len = 2usize;
            let maxlen = (n - ip - len).min(MAX_REF);
            let op = out.len();
            if op + 3 + 1 >= out_len && op - usize::from(lit == 0) + 3 + 1 >= out_len {
                return None;
            }
            close_run(&mut out, lit);
            // liblzf compares the next 16 bytes unconditionally when more than 16 may match.
            let mut stopped = false;
            if maxlen > 16 {
                for _ in 0..16 {
                    len += 1;
                    if at(r + len) != at(ip + len) {
                        stopped = true;
                        break;
                    }
                }
            }
            if !stopped {
                loop {
                    len += 1;
                    if !(len < maxlen && at(r + len) == at(ip + len)) {
                        break;
                    }
                }
            }
            len -= 2;
            ip += 1;
            if len < 7 {
                out.push(((off >> 8) + (len << 5)) as u8);
            } else {
                out.push(((off >> 8) + (7 << 5)) as u8);
                out.push((len - 7) as u8);
            }
            out.push(off as u8);
            lit = 0;
            out.push(0);
            ip += len + 1;
            if ip.saturating_add(2) >= n {
                break;
            }
            ip -= 2;
            hval = (at(ip) << 8) | at(ip + 1);
            hval = (hval << 8) | at(ip + 2);
            if let Some(s) = htab.get_mut(idx(hval)) {
                *s = ip;
            }
            ip += 1;
            hval = (hval << 8) | at(ip + 2);
            if let Some(s) = htab.get_mut(idx(hval)) {
                *s = ip;
            }
            ip += 1;
        } else {
            if out.len() >= out_len {
                return None;
            }
            lit += 1;
            out.push(input.get(ip).copied().unwrap_or(0));
            ip += 1;
            if lit == MAX_LIT {
                close_run(&mut out, lit);
                lit = 0;
                out.push(0);
            }
        }
    }
    if out.len() + 3 > out_len {
        return None;
    }
    while ip < n {
        lit += 1;
        out.push(input.get(ip).copied().unwrap_or(0));
        ip += 1;
        if lit == MAX_LIT {
            close_run(&mut out, lit);
            lit = 0;
            out.push(0);
        }
    }
    close_run(&mut out, lit);
    (out.len() <= out_len).then_some(out)
}

/// Serialises `dbs` into `sink` with the generic encodings, chunk by chunk. Returns the
/// number of keys written.
pub fn write(
    header: &RdbHeader,
    dbs: &[(u32, Vec<(Bytes, Entry)>)],
    sink: &mut dyn FnMut(&[u8]),
) -> u64 {
    write_encoded(header, &Encoding::default(), dbs, sink)
}

/// Serialises `dbs` into `sink` with `enc`, chunk by chunk. Returns the number of keys
/// written.
pub fn write_encoded(
    header: &RdbHeader,
    enc: &Encoding,
    dbs: &[(u32, Vec<(Bytes, Entry)>)],
    sink: &mut dyn FnMut(&[u8]),
) -> u64 {
    let dbs: Vec<(u32, Vec<(Bytes, Slot)>)> = dbs
        .iter()
        .map(|(db, entries)| {
            let slots = entries
                .iter()
                .map(|(k, e)| (k.clone(), e.clone().into()))
                .collect();
            (*db, slots)
        })
        .collect();
    write_slots(header, enc, None, &dbs, sink)
}

/// [`write_encoded`] for values of every type. Sorted sets are written as listpacks within
/// `zset` (most members, longest member) or as type 5; streams are left out.
pub(crate) fn write_slots(
    header: &RdbHeader,
    enc: &Encoding,
    zset: Option<(usize, usize)>,
    dbs: &[(u32, Vec<(Bytes, Slot)>)],
    sink: &mut dyn FnMut(&[u8]),
) -> u64 {
    let mut o = Out {
        sink,
        buf: Vec::with_capacity(16 * 1024),
        crc: 0,
        lzf: enc.lzf,
    };
    o.bytes(b"REDIS");
    o.bytes(header.version.as_bytes());
    for (k, v) in &header.aux {
        o.bytes(&[0xFA]);
        o.string(k.as_bytes());
        o.string(v.as_bytes());
    }
    let mut keys = 0u64;
    for (db, all) in dbs {
        let entries: Vec<&(Bytes, Slot)> = all
            .iter()
            .filter(|(_, e)| !matches!(e.data, Stored::Stream(_)))
            .collect();
        if entries.is_empty() && !all.is_empty() {
            continue;
        }
        o.bytes(&[0xFE]);
        o.len(u64::from(*db));
        o.bytes(&[0xFB]);
        o.usize_len(entries.len());
        o.usize_len(
            entries
                .iter()
                .filter(|(_, e)| e.expire_at_ms.is_some())
                .count(),
        );
        for (key, e) in entries {
            if let Some(ms) = e.expire_at_ms {
                o.bytes(&[0xFC]);
                o.bytes(&ms.to_le_bytes());
            }
            if write_value(&mut o, enc, zset, Some(key), &e.data) {
                keys = keys.saturating_add(1);
            }
        }
    }
    o.bytes(&[0xFF]);
    o.flush();
    let trailer = if header.checksum {
        o.crc.to_le_bytes()
    } else {
        [0u8; 8]
    };
    (o.sink)(&trailer);
    keys
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyspace::Data;

    #[test]
    fn crc64_check_value() {
        // Check value of the Jones CRC-64 with initial value 0 over "123456789".
        assert_eq!(crc64(0, b"123456789"), 0xe9c6_d914_c4b8_d9ca);
    }

    #[test]
    fn layout() {
        let h = RdbHeader {
            version: "0009".into(),
            aux: vec![("k".into(), "v".into())],
            checksum: true,
        };
        let dbs = vec![(
            0,
            vec![
                (
                    Bytes::from_static(b"a"),
                    Entry {
                        data: Data::Str(Bytes::from_static(b"12")),
                        expire_at_ms: None,
                    },
                ),
                (
                    Bytes::from_static(b"b"),
                    Entry {
                        data: Data::Str(Bytes::from_static(b"x")),
                        expire_at_ms: Some(1),
                    },
                ),
            ],
        )];
        let mut out = Vec::new();
        let n = write(&h, &dbs, &mut |c| out.extend_from_slice(c));
        assert_eq!(n, 2);
        let body_len = out.len() - 8;
        let expected: &[u8] = &[
            b'R', b'E', b'D', b'I', b'S', b'0', b'0', b'0', b'9', 0xFA, 1, b'k', 1, b'v', 0xFE, 0,
            0xFB, 2, 1, 0, 1, b'a', 0xC0, 12, 0xFC, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, b'b', 1, b'x',
            0xFF,
        ];
        assert_eq!(&out[..body_len], expected);
        assert_eq!(out[body_len..], crc64(0, expected).to_le_bytes());
    }

    #[test]
    fn lengths_and_ints() {
        assert_eq!(canonical_int(b"-5"), Some(-5));
        assert_eq!(canonical_int(b"05"), None);
        assert_eq!(canonical_int(b"+5"), None);
        let mut out = Vec::new();
        let mut sink = |c: &[u8]| out.extend_from_slice(c);
        let mut o = Out {
            sink: &mut sink,
            buf: Vec::new(),
            crc: 0,
            lzf: false,
        };
        o.len(63);
        o.len(64);
        o.len(16384);
        o.len(1 << 33);
        o.flush();
        drop(o);
        assert_eq!(
            out,
            vec![
                63, 0x40, 64, 0x80, 0, 0, 0x40, 0, 0x81, 0, 0, 0, 2, 0, 0, 0, 0
            ]
        );
    }
}
