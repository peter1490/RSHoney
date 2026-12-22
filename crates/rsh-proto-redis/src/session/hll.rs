//! HyperLogLog (`data_types.hyperloglog`): `PFADD`, `PFCOUNT` and `PFMERGE` over string
//! values in the server's own layout (16-byte header, sparse or dense registers), so that
//! `GET` of a HyperLogLog reads as the reference's does.

use bytes::Bytes;

use super::server::Prop;
use super::{Done, KErr, Session, arg, count, int};
use crate::data_types::HllSpec;
use crate::keyspace::{Slot, Stored};

const P: u32 = 14;
const Q: u32 = 64 - P;
const REGISTERS: usize = 1 << P;
const HEADER: usize = 16;
const DENSE_LEN: usize = HEADER + (REGISTERS * 6).div_ceil(8);
const SEED: u64 = 0xadc8_3b19;
/// Largest register value the sparse opcodes hold.
const SPARSE_MAX_VALUE: u8 = 32;
const SPARSE_DEFAULT_MAX: usize = 3000;

/// Why a value could not be used.
enum Bad {
    /// Not a HyperLogLog at all.
    NotHll,
    /// The header is right and the registers are not.
    Corrupt,
}

fn murmur64a(key: &[u8], seed: u64) -> u64 {
    const M: u64 = 0xc6a4_a793_5bd1_e995;
    const R: u32 = 47;
    let mix = |mut k: u64| {
        k = k.wrapping_mul(M);
        k ^= k >> R;
        k.wrapping_mul(M)
    };
    let mut h = seed ^ u64::try_from(key.len()).unwrap_or(0).wrapping_mul(M);
    let (chunks, rest) = key.as_chunks::<8>();
    for c in chunks {
        h ^= mix(u64::from_le_bytes(*c));
        h = h.wrapping_mul(M);
    }
    if !rest.is_empty() {
        let tail = rest
            .iter()
            .enumerate()
            .fold(0u64, |t, (i, &b)| t | (u64::from(b) << (8 * i)));
        h = (h ^ tail).wrapping_mul(M);
    }
    h ^= h >> R;
    h = h.wrapping_mul(M);
    h ^ (h >> R)
}

/// The register an element goes to and the value it asks for.
fn pattern(element: &[u8]) -> (usize, u8) {
    let h = murmur64a(element, SEED);
    let index = usize::try_from(h & (REGISTERS as u64 - 1)).unwrap_or(0);
    let rest = (h >> P) | (1u64 << Q);
    let count = u8::try_from(rest.trailing_zeros() + 1).unwrap_or(u8::MAX);
    (index, count)
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Zero,
    Val(u8),
}

/// One sparse opcode: what it says, how many registers and how many bytes.
fn opcode(v: &[u8], at: usize) -> Option<(Kind, usize, usize)> {
    let b = *v.get(at)?;
    Some(match b >> 6 {
        0 => (Kind::Zero, usize::from(b & 0x3f) + 1, 1),
        1 => {
            let low = *v.get(at + 1)?;
            let len = (usize::from(b & 0x3f) << 8 | usize::from(low)) + 1;
            (Kind::Zero, len, 2)
        }
        _ => (
            Kind::Val(((b >> 2) & 0x1f) + 1),
            usize::from(b & 0x3) + 1,
            1,
        ),
    })
}

/// A `VAL` opcode of `value` (1 to 32) over `len` (1 to 4) registers.
fn val_byte(value: u8, len: usize) -> u8 {
    let len = u8::try_from(len.clamp(1, 4) - 1).unwrap_or(0);
    0x80 | (value.clamp(1, SPARSE_MAX_VALUE) - 1) << 2 | len
}

fn zero_run(out: &mut Vec<u8>, len: usize) {
    let n = len.clamp(1, REGISTERS) - 1;
    let low = u8::try_from(n & 0xff).unwrap_or(0);
    if n < 64 {
        out.push(low);
    } else {
        out.push(0x40 | u8::try_from(n >> 8).unwrap_or(0));
        out.push(low);
    }
}

fn dense_get(regs: &[u8], i: usize) -> u8 {
    let (byte, bit) = (i * 6 / 8, i * 6 % 8);
    let low = u16::from(regs.get(byte).copied().unwrap_or(0));
    let high = u16::from(regs.get(byte + 1).copied().unwrap_or(0));
    u8::try_from(((low | high << 8) >> bit) & 63).unwrap_or(0)
}

fn dense_set(regs: &mut [u8], i: usize, value: u8) {
    let (byte, bit) = (i * 6 / 8, i * 6 % 8);
    let mask = 63u16 << bit;
    let bits = u16::from(value & 63) << bit;
    for (k, b) in regs.iter_mut().skip(byte).take(2).enumerate() {
        let shift = 8 * k;
        let m = u8::try_from((mask >> shift) & 0xff).unwrap_or(0);
        let x = u8::try_from((bits >> shift) & 0xff).unwrap_or(0);
        *b = (*b & !m) | x;
    }
}

fn check(v: &[u8]) -> Result<(), Bad> {
    let ok = v.len() >= HEADER
        && v.starts_with(b"HYLL")
        && match v.get(4) {
            Some(0) => v.len() == DENSE_LEN,
            Some(1) => true,
            _ => false,
        };
    if ok { Ok(()) } else { Err(Bad::NotHll) }
}

/// A new, empty sparse value.
fn empty() -> Vec<u8> {
    let mut v = b"HYLL\x01\0\0\0\0\0\0\0\0\0\0\0".to_vec();
    zero_run(&mut v, REGISTERS);
    v
}

fn invalidate(v: &mut [u8]) {
    if let Some(b) = v.get_mut(HEADER - 1) {
        *b |= 0x80;
    }
}

/// The registers of a checked value, raising `max` to them.
fn merge_into(v: &[u8], max: &mut [u8]) -> Result<(), Bad> {
    if v.get(4) == Some(&0) {
        let regs = v.get(HEADER..).unwrap_or(&[]);
        for (i, m) in max.iter_mut().enumerate() {
            *m = (*m).max(dense_get(regs, i));
        }
        return Ok(());
    }
    let (mut at, mut first) = (HEADER, 0usize);
    while at < v.len() {
        let (kind, len, size) = opcode(v, at).ok_or(Bad::Corrupt)?;
        let run = max.get_mut(first..first + len).ok_or(Bad::Corrupt)?;
        if let Kind::Val(value) = kind {
            for m in run {
                *m = (*m).max(value);
            }
        }
        first += len;
        at += size;
    }
    if first == max.len() {
        Ok(())
    } else {
        Err(Bad::Corrupt)
    }
}

/// Rewrites a checked sparse value as dense, keeping the header.
fn to_dense(v: &mut Vec<u8>) -> Result<(), Bad> {
    if v.get(4) == Some(&0) {
        return Ok(());
    }
    let mut regs = vec![0u8; REGISTERS];
    merge_into(v, &mut regs)?;
    let mut out = v.get(..HEADER).ok_or(Bad::Corrupt)?.to_vec();
    if let Some(e) = out.get_mut(4) {
        *e = 0;
    }
    out.resize(DENSE_LEN, 0);
    let dense = out.get_mut(HEADER..).ok_or(Bad::Corrupt)?;
    for (i, &r) in regs.iter().enumerate() {
        if r > 0 {
            dense_set(dense, i, r);
        }
    }
    *v = out;
    Ok(())
}

/// Sets register `index` of a sparse value. `Ok(None)`: the value must be dense first.
fn sparse_set(
    v: &mut Vec<u8>,
    index: usize,
    value: u8,
    max_bytes: usize,
) -> Result<Option<bool>, Bad> {
    if value > SPARSE_MAX_VALUE {
        return Ok(None);
    }
    let (mut at, mut first, mut prev) = (HEADER, 0usize, None);
    let (kind, len, size) = loop {
        let op = opcode(v, at).ok_or(Bad::Corrupt)?;
        if index < first + op.1 {
            break op;
        }
        prev = Some(at);
        first += op.1;
        at += op.2;
    };
    match kind {
        Kind::Val(old) if old >= value => return Ok(Some(false)),
        _ if len == 1 && size == 1 => {
            if let Some(b) = v.get_mut(at) {
                *b = val_byte(value, 1);
            }
        }
        _ => {
            let before = index - first;
            let after = first + len - 1 - index;
            let mut seq = Vec::with_capacity(5);
            let run = |seq: &mut Vec<u8>, n: usize| match kind {
                _ if n == 0 => {}
                Kind::Zero => zero_run(seq, n),
                Kind::Val(old) => seq.push(val_byte(old, n)),
            };
            run(&mut seq, before);
            seq.push(val_byte(value, 1));
            run(&mut seq, after);
            if seq.len() > size && v.len() + (seq.len() - size) > max_bytes {
                return Ok(None);
            }
            v.splice(at..at + size, seq);
        }
    }
    // Join neighbouring runs of one value, looking at a few opcodes from the one before.
    let mut p = prev.unwrap_or(HEADER);
    let mut scan = 5;
    while p < v.len() && scan > 0 {
        scan -= 1;
        let Some((Kind::Val(a), len_a, _)) = opcode(v, p) else {
            p += opcode(v, p).map_or(1, |o| o.2);
            continue;
        };
        if let Some((Kind::Val(b), len_b, _)) = opcode(v, p + 1)
            && a == b
            && len_a + len_b <= 4
        {
            if let Some(x) = v.get_mut(p + 1) {
                *x = val_byte(a, len_a + len_b);
            }
            v.remove(p);
            continue;
        }
        p += 1;
    }
    invalidate(v);
    Ok(Some(true))
}

/// Raises register `index` to `value`; true when it was lower.
fn set_register(v: &mut Vec<u8>, index: usize, value: u8, max_bytes: usize) -> Result<bool, Bad> {
    if v.get(4) == Some(&1) {
        if let Some(changed) = sparse_set(v, index, value, max_bytes)? {
            return Ok(changed);
        }
        to_dense(v)?;
    }
    let regs = v.get_mut(HEADER..).ok_or(Bad::Corrupt)?;
    if dense_get(regs, index) >= value {
        return Ok(false);
    }
    dense_set(regs, index, value);
    invalidate(v);
    Ok(true)
}

fn sigma(mut x: f64) -> f64 {
    if x == 1.0 {
        return f64::INFINITY;
    }
    let (mut y, mut z) = (1.0, x);
    loop {
        x *= x;
        let last = z;
        z += x * y;
        y += y;
        if last == z || !z.is_finite() {
            return z;
        }
    }
}

fn tau(mut x: f64) -> f64 {
    if x == 0.0 || x == 1.0 {
        return 0.0;
    }
    let (mut y, mut z) = (1.0, 1.0 - x);
    loop {
        x = x.sqrt();
        let last = z;
        y *= 0.5;
        z -= (1.0 - x).powi(2) * y;
        if last == z || !z.is_finite() {
            return z / 3.0;
        }
    }
}

/// The estimated cardinality of `regs`.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn estimate(regs: &[u8]) -> u64 {
    let mut histogram = [0u32; 64];
    for &r in regs {
        if let Some(h) = histogram.get_mut(usize::from(r & 63)) {
            *h += 1;
        }
    }
    let at = |i: u32| f64::from(histogram.get(i as usize).copied().unwrap_or(0));
    let m = REGISTERS as f64;
    let mut z = m * tau((m - at(Q + 1)) / m);
    for j in (1..=Q).rev() {
        z += at(j);
        z *= 0.5;
    }
    z += m * sigma(at(0) / m);
    (0.721_347_520_444_481_7 * m * m / z).round() as u64
}

impl Session {
    fn sparse_limit(&self, spec: &HllSpec) -> usize {
        self.config_value(&spec.sparse_max_bytes)
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(SPARSE_DEFAULT_MAX)
            .min(DENSE_LEN)
    }

    /// The checked value at `key`; `None`: no key.
    fn hll_at(&mut self, key: &[u8]) -> Result<Option<Bytes>, Result<Bad, KErr>> {
        match self.bytes_at(key) {
            Err(e) => Err(Err(e)),
            Ok(None) => Ok(None),
            Ok(Some(b)) => match check(&b) {
                Ok(()) => Ok(Some(b)),
                Err(e) => Err(Ok(e)),
            },
        }
    }

    fn hll_error(
        &mut self,
        spec: &HllSpec,
        e: Result<Bad, KErr>,
        canon: &str,
        args: &[Bytes],
    ) -> Done {
        match e {
            Ok(Bad::NotHll) => Done::reply(self.err(&spec.not_hll, canon, args)),
            Ok(Bad::Corrupt) => Done::reply(self.err(&spec.corrupted, canon, args)),
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }

    /// Writes `value` to `key`, keeping its expiry.
    fn hll_store(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), KErr> {
        let db = self.db;
        self.view(|v| {
            let expire_at_ms = v.slot(db, key).and_then(|s| s.expire_at_ms);
            v.set_slot(
                db,
                key,
                Slot {
                    data: Stored::Str(Bytes::from(value)),
                    expire_at_ms,
                },
            )
            .map_err(|_| KErr::Full)
        })?;
        self.mark_raw(key);
        Ok(())
    }

    /// The HyperLogLog commands; `None`: not one of them.
    pub(super) fn hll_cmd(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        let spec = self.p.data_types.hyperloglog.clone()?;
        Some(match canon {
            "pfadd" => self.pfadd(&spec, canon, args),
            "pfcount" => self.pfcount(&spec, canon, args),
            "pfmerge" => self.pfmerge(&spec, canon, args),
            _ => return None,
        })
    }

    fn pfadd(&mut self, spec: &HllSpec, canon: &str, args: &[Bytes]) -> Done {
        let key = arg(args, 1).to_vec();
        let max = self.sparse_limit(spec);
        let (mut v, created) = match self.hll_at(&key) {
            Ok(Some(b)) => (b.to_vec(), false),
            Ok(None) => (empty(), true),
            Err(e) => return self.hll_error(spec, e, canon, args),
        };
        let mut changed = false;
        for element in args.get(2..).unwrap_or(&[]) {
            let (index, value) = pattern(element);
            match set_register(&mut v, index, value, max) {
                Ok(c) => changed |= c,
                Err(e) => return self.hll_error(spec, Ok(e), canon, args),
            }
        }
        if !changed && !created {
            self.prop = Prop::Nothing;
            return Done::reply(int(0));
        }
        invalidate(&mut v);
        match self.hll_store(&key, v) {
            Ok(()) => Done::reply(int(1)),
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }

    fn pfcount(&mut self, spec: &HllSpec, canon: &str, args: &[Bytes]) -> Done {
        let keys = args.get(1..).unwrap_or(&[]);
        let mut regs = vec![0u8; REGISTERS];
        self.prop = Prop::Nothing;
        if let [key] = keys {
            let mut v = match self.hll_at(key) {
                Ok(Some(b)) => b.to_vec(),
                Ok(None) => return Done::reply(int(0)),
                Err(e) => return self.hll_error(spec, e, canon, args),
            };
            let cached = v
                .get(8..HEADER)
                .and_then(|c| <[u8; 8]>::try_from(c).ok())
                .map_or(u64::MAX, u64::from_le_bytes);
            if cached >> 63 == 0 {
                return Done::reply(int(i64::try_from(cached).unwrap_or(i64::MAX)));
            }
            if let Err(e) = merge_into(&v, &mut regs) {
                return self.hll_error(spec, Ok(e), canon, args);
            }
            let n = estimate(&regs);
            // The estimate is cached in the value, which is a write replicas get.
            if let Some(c) = v.get_mut(8..HEADER) {
                c.copy_from_slice(&n.to_le_bytes());
            }
            if let Err(e) = self.hll_store(key, v) {
                return Done::reply(self.kerr(e, canon, args));
            }
            self.prop = Prop::Instead(vec![args.to_vec()]);
            return Done::reply(int(i64::try_from(n).unwrap_or(i64::MAX)));
        }
        for key in keys {
            let v = match self.hll_at(key) {
                Ok(Some(b)) => b,
                Ok(None) => continue,
                Err(e) => return self.hll_error(spec, e, canon, args),
            };
            if let Err(e) = merge_into(&v, &mut regs) {
                return self.hll_error(spec, Ok(e), canon, args);
            }
        }
        let n = estimate(&regs);
        Done::reply(count(usize::try_from(n).unwrap_or(usize::MAX)))
    }

    fn pfmerge(&mut self, spec: &HllSpec, canon: &str, args: &[Bytes]) -> Done {
        let mut regs = vec![0u8; REGISTERS];
        let mut dense = false;
        for key in args.get(1..).unwrap_or(&[]) {
            let v = match self.hll_at(key) {
                Ok(Some(b)) => b,
                Ok(None) => continue,
                Err(e) => return self.hll_error(spec, e, canon, args),
            };
            dense |= v.get(4) == Some(&0);
            if let Err(e) = merge_into(&v, &mut regs) {
                return self.hll_error(spec, Ok(e), canon, args);
            }
        }
        let key = arg(args, 1).to_vec();
        let max = self.sparse_limit(spec);
        let mut v = match self.hll_at(&key) {
            Ok(Some(b)) => b.to_vec(),
            Ok(None) => empty(),
            Err(e) => return self.hll_error(spec, e, canon, args),
        };
        if dense && let Err(e) = to_dense(&mut v) {
            return self.hll_error(spec, Ok(e), canon, args);
        }
        for (i, &r) in regs.iter().enumerate() {
            if r > 0
                && let Err(e) = set_register(&mut v, i, r, max)
            {
                return self.hll_error(spec, Ok(e), canon, args);
            }
        }
        invalidate(&mut v);
        match self.hll_store(&key, v) {
            Ok(()) => Done::reply(self.ok()),
            Err(e) => Done::reply(self.kerr(e, canon, args)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn run(elements: &[Vec<u8>], max: usize) -> Vec<u8> {
        let mut v = empty();
        for e in elements {
            let (i, c) = pattern(e);
            let _ = set_register(&mut v, i, c, max);
        }
        v
    }

    proptest! {
        /// The opcode surgery keeps exactly the registers a plain array would hold, stays
        /// within its limit and turns dense beyond it.
        #[test]
        fn sparse_matches_plain_registers(
            elements in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..12), 0..600),
            max in prop_oneof![Just(40usize), Just(3000usize)],
        ) {
            let v = run(&elements, max);
            let mut want = vec![0u8; REGISTERS];
            for e in &elements {
                let (i, c) = pattern(e);
                want[i] = want[i].max(c);
            }
            let mut got = vec![0u8; REGISTERS];
            prop_assert!(merge_into(&v, &mut got).is_ok());
            prop_assert_eq!(&got, &want);
            prop_assert!(v.len() <= max.max(18) || v.len() == DENSE_LEN);
        }

        #[test]
        fn hostile_values_do_not_panic(
            tail in prop::collection::vec(any::<u8>(), 0..64),
            dense in any::<bool>(),
            index in 0..REGISTERS,
            value in 1u8..64,
        ) {
            let mut v = if dense { b"HYLL\x00".to_vec() } else { b"HYLL\x01".to_vec() };
            v.extend_from_slice(&[0; 11]);
            v.extend_from_slice(&tail);
            if check(&v).is_ok() {
                let mut regs = vec![0u8; REGISTERS];
                let _ = merge_into(&v, &mut regs);
                let _ = set_register(&mut v, index, value, 3000);
            }
        }
    }
}
