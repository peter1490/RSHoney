//! Bitmaps (`data_types.bitmaps`): `SETBIT`, `GETBIT`, `BITCOUNT`, `BITPOS`, `BITOP`,
//! `BITFIELD` and `BITFIELD_RO` over string values.

use std::collections::HashMap;

use bytes::Bytes;

use super::server::Prop;
use super::{Done, KErr, Session, arg, count, int, parse_int, upper};
use crate::data_types::{BitfieldSpec, BitmapSpec};
use crate::keyspace::{Slot, Stored};
use crate::persona::ReplySpec;
use crate::resp::Value;

/// The largest string a bit offset may reach (the server's default `proto-max-bulk-len`).
const MAX_STRING: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy)]
enum Unit {
    Byte,
    Bit,
}

/// A bit range `[first, last]` of a value of `len` bytes, from `BITCOUNT`-style indexes.
/// `None`: empty.
fn bit_range(start: i64, end: i64, unit: Unit, len: usize) -> Option<(u64, u64)> {
    let len = u64::try_from(len).ok()?;
    let total = match unit {
        Unit::Byte => len,
        Unit::Bit => len.saturating_mul(8),
    };
    let total = i64::try_from(total).ok()?;
    if start < 0 && end < 0 && start > end {
        return None;
    }
    let fix = |i: i64| {
        if i < 0 {
            i.saturating_add(total).max(0)
        } else {
            i
        }
    };
    let (s, e) = (fix(start), fix(end).min(total.saturating_sub(1)));
    if s > e {
        return None;
    }
    let (s, e) = (u64::try_from(s).ok()?, u64::try_from(e).ok()?);
    Some(match unit {
        Unit::Byte => (s.saturating_mul(8), e.saturating_mul(8).saturating_add(7)),
        Unit::Bit => (s, e),
    })
}

fn bit(b: &[u8], at: u64) -> u8 {
    let Some(byte) = usize::try_from(at / 8).ok().and_then(|i| b.get(i)) else {
        return 0;
    };
    (byte >> (7 - (at % 8))) & 1
}

/// Set bits of `first..=last`.
fn ones(b: &[u8], first: u64, last: u64) -> u64 {
    let (from, to) = (first / 8, last / 8);
    let mut n = 0u64;
    for i in from..=to {
        let Some(&byte) = usize::try_from(i).ok().and_then(|i| b.get(i)) else {
            break;
        };
        let mut byte = byte;
        if i == from {
            byte &= 0xff >> (first % 8);
        }
        if i == to {
            byte &= 0xff << (7 - (last % 8));
        }
        n += u64::from(byte.count_ones());
    }
    n
}

/// The first bit equal to `want` in `first..=last`.
fn find(b: &[u8], want: u8, first: u64, last: u64) -> Option<u64> {
    let skip = if want == 1 { 0x00 } else { 0xff };
    let mut at = first;
    while at <= last {
        if at.is_multiple_of(8)
            && at.saturating_add(7) <= last
            && usize::try_from(at / 8).ok().and_then(|i| b.get(i)) == Some(&skip)
        {
            at += 8;
            continue;
        }
        if bit(b, at) == want {
            return Some(at);
        }
        at += 1;
    }
    None
}

/// What a `BITFIELD` subcommand does when the value does not fit.
#[derive(Clone, Copy)]
enum Overflow {
    Wrap,
    Sat,
    Fail,
}

#[derive(Clone, Copy)]
enum FieldOp {
    Get,
    Set(i64),
    Incr(i64),
}

/// One `GET`, `SET` or `INCRBY` of a `BITFIELD`.
#[derive(Clone, Copy)]
struct Field {
    op: FieldOp,
    signed: bool,
    width: u32,
    offset: u64,
    overflow: Overflow,
}

impl Field {
    fn writes(&self) -> bool {
        !matches!(self.op, FieldOp::Get)
    }

    /// The field's value in `b`, bits past the end reading as zero.
    fn read(&self, b: &[u8]) -> i128 {
        let mut v: i128 = 0;
        for i in 0..u64::from(self.width) {
            v = (v << 1) | i128::from(bit(b, self.offset.saturating_add(i)));
        }
        if self.signed && v >> (self.width - 1) == 1 {
            v -= 1i128 << self.width;
        }
        v
    }

    fn write(&self, b: &mut [u8], v: i128) {
        for i in 0..self.width {
            let at = self.offset.saturating_add(u64::from(i));
            let Some(byte) = usize::try_from(at / 8).ok().and_then(|i| b.get_mut(i)) else {
                return;
            };
            let mask = 0x80u8 >> (at % 8);
            if (v >> (self.width - 1 - i)) & 1 == 1 {
                *byte |= mask;
            } else {
                *byte &= !mask;
            }
        }
    }

    /// Applies the subcommand; the reply, and whether it wrote.
    fn apply(&self, b: &mut [u8]) -> (Option<i128>, bool) {
        let old = self.read(b);
        let target = match self.op {
            FieldOp::Get => return (Some(old), false),
            // An unsigned field reads a negative operand as the large number it is in 64
            // bits.
            FieldOp::Set(v) if self.signed => i128::from(v),
            FieldOp::Set(v) => i128::from(v.cast_unsigned()),
            FieldOp::Incr(n) => old + i128::from(n),
        };
        let span = 1i128 << self.width;
        let (min, max) = if self.signed {
            (-(span >> 1), (span >> 1) - 1)
        } else {
            (0, span - 1)
        };
        let new = if (min..=max).contains(&target) {
            target
        } else {
            match self.overflow {
                Overflow::Wrap => (target - min).rem_euclid(span) + min,
                Overflow::Sat => target.clamp(min, max),
                Overflow::Fail => return (None, false),
            }
        };
        self.write(b, new);
        let reply = match self.op {
            FieldOp::Set(_) => old,
            _ => new,
        };
        (Some(reply), true)
    }
}

/// `i1`..`i64` or `u1`..`u63`.
fn field_type(a: &[u8]) -> Option<(bool, u32)> {
    let (&sign, width) = a.split_first()?;
    let signed = match sign {
        b'i' => true,
        b'u' => false,
        _ => return None,
    };
    let width = u32::try_from(parse_int(width)?).ok()?;
    let max = if signed { 64 } else { 63 };
    (1..=max).contains(&width).then_some((signed, width))
}

/// A bit offset, or `#n`: the `n`th field of `width` bits.
fn field_offset(a: &[u8], width: u32) -> Option<u64> {
    let (scale, digits) = match a.strip_prefix(b"#") {
        Some(d) => (u64::from(width), d),
        None => (1, a),
    };
    let at = u64::try_from(parse_int(digits)?).ok()?.checked_mul(scale)?;
    (at / 8 < MAX_STRING).then_some(at)
}

/// `BITOP`.
#[derive(Clone, Copy)]
enum Op {
    And,
    Or,
    Xor,
    Not,
    Diff,
    Diff1,
    AndOr,
    One,
}

/// `sources` combined into `len` bytes, each read as zero-padded. The work is that of the
/// sources' own bytes, however many of them there are.
fn combine(op: Op, len: usize, sources: &[Bytes]) -> Vec<u8> {
    let (first, others) = match sources.split_first() {
        Some((first, others)) => (&first[..], others),
        None => (&[][..], sources),
    };
    let mut out = first.to_vec();
    out.resize(len, 0);
    match op {
        Op::Not => out.iter_mut().for_each(|a| *a = !*a),
        Op::And => {
            let short = sources.iter().map(Bytes::len).min().unwrap_or(0);
            for s in others {
                let both = out.iter_mut().zip(s.iter()).take(short);
                both.for_each(|(a, b)| *a &= b);
            }
            out.iter_mut().skip(short).for_each(|a| *a = 0);
        }
        Op::Or => {
            for s in others {
                out.iter_mut().zip(s.iter()).for_each(|(a, b)| *a |= b);
            }
        }
        Op::Xor => {
            for s in others {
                out.iter_mut().zip(s.iter()).for_each(|(a, b)| *a ^= b);
            }
        }
        Op::Diff | Op::Diff1 | Op::AndOr => {
            let mut any = vec![0u8; len];
            for s in others {
                any.iter_mut().zip(s.iter()).for_each(|(a, b)| *a |= b);
            }
            for (a, any) in out.iter_mut().zip(any) {
                *a = match op {
                    Op::Diff => *a & !any,
                    Op::Diff1 => !*a & any,
                    _ => *a & any,
                };
            }
        }
        Op::One => {
            let mut twice = vec![0u8; len];
            for s in others {
                for ((once, twice), b) in out.iter_mut().zip(&mut twice).zip(s.iter()) {
                    *twice |= *once & b;
                    *once |= b;
                }
            }
            out.iter_mut().zip(twice).for_each(|(a, t)| *a &= !t);
        }
    }
    out
}

/// The keys to read for `BITOP`: the first (`DIFF`, `DIFF1` and `ANDOR` set it apart), then
/// each other key once with the number of its copies that count. A request can name one large
/// key any number of times.
fn copies_that_count(op: Op, keys: &[Bytes]) -> Vec<(&Bytes, usize)> {
    let mut at: HashMap<&Bytes, usize> = HashMap::new();
    let mut out: Vec<(&Bytes, usize)> = Vec::new();
    let mut keys = keys.iter();
    out.extend(keys.next().map(|k| (k, 1)));
    for key in keys {
        let i = *at.entry(key).or_insert(out.len());
        match out.get_mut(i) {
            Some((_, n)) => *n = n.saturating_add(1),
            None => out.push((key, 1)),
        }
    }
    for (_, n) in out.iter_mut().skip(1) {
        *n = match op {
            Op::Xor => *n % 2,
            Op::One => (*n).min(2),
            _ => 1,
        };
    }
    out
}

impl Session {
    /// The string at `key`: `Ok(None)` when there is no key.
    pub(super) fn bytes_at(&mut self, key: &[u8]) -> Result<Option<Bytes>, KErr> {
        self.peek_value(key, |slot| match slot.map(|s| &s.data) {
            None => Ok(None),
            Some(Stored::Str(b)) => Ok(Some(b.clone())),
            Some(_) => Err(KErr::WrongType),
        })
    }

    fn berr(&mut self, spec: &ReplySpec, canon: &str, args: &[Bytes]) -> Done {
        Done::reply(self.err(spec, canon, args))
    }

    /// The bitmap commands; `None`: not one of them.
    pub(super) fn bit_cmd(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        let spec = self.p.data_types.bitmaps.clone()?;
        Some(match canon {
            "setbit" => self.setbit(&spec, canon, args),
            "getbit" => match Self::bit_offset(arg(args, 2)) {
                None => self.berr(&spec.bad_offset, canon, args),
                Some(at) => match self.bytes_at(arg(args, 1)) {
                    Ok(b) => Done::reply(int(i64::from(bit(b.as_deref().unwrap_or(&[]), at)))),
                    Err(e) => Done::reply(self.kerr(e, canon, args)),
                },
            },
            "bitcount" => self.bitcount(canon, args),
            "bitpos" => self.bitpos(&spec, canon, args),
            "bitop" => self.bitop(&spec, canon, args),
            "bitfield" | "bitfield_ro" => {
                let fields = spec.bitfield.clone()?;
                self.bitfield(&fields, &spec, canon, args)
            }
            _ => return None,
        })
    }

    fn bit_offset(a: &[u8]) -> Option<u64> {
        let at = u64::try_from(parse_int(a)?).ok()?;
        (at / 8 < MAX_STRING).then_some(at)
    }

    fn setbit(&mut self, spec: &BitmapSpec, canon: &str, args: &[Bytes]) -> Done {
        let Some(at) = Self::bit_offset(arg(args, 2)) else {
            return self.berr(&spec.bad_offset, canon, args);
        };
        let value = match arg(args, 3) {
            b"0" => 0u8,
            b"1" => 1,
            _ => return self.berr(&spec.bad_bit, canon, args),
        };
        let need = usize::try_from(at / 8)
            .unwrap_or(usize::MAX)
            .saturating_add(1);
        let db = self.db;
        let key = arg(args, 1).to_vec();
        // Growing is bounded by the overlay's byte limit before anything is allocated.
        let grow = self
            .bytes_at(&key)
            .ok()
            .map_or(need, |b| need.saturating_sub(b.map_or(0, |b| b.len())));
        let before = self.string_before(&key);
        let r = self.view(|v| {
            v.update_slot(db, &key, grow, |slot| {
                let fresh = slot.is_none();
                let mut current = match slot.as_ref().map(|s| &s.data) {
                    None => Vec::new(),
                    Some(Stored::Str(b)) => b.to_vec(),
                    Some(_) => return (Err(KErr::WrongType), 0, 0),
                };
                let old_len = current.len();
                if current.len() < need {
                    current.resize(need, 0);
                }
                let mask = 0x80u8 >> (at % 8);
                let Some(byte) = current.get_mut(need - 1) else {
                    return (Ok((0, false)), 0, 0);
                };
                let old = u8::from(*byte & mask != 0);
                if value == 1 {
                    *byte |= mask;
                } else {
                    *byte &= !mask;
                }
                let changed = fresh || old != value || current.len() != old_len;
                if !changed {
                    return (Ok((old, false)), 0, 0);
                }
                let added = current.len();
                let data = Stored::Str(Bytes::from(current));
                match slot {
                    Some(s) => s.data = data,
                    None => {
                        *slot = Some(Slot {
                            data,
                            expire_at_ms: None,
                        });
                    }
                }
                (Ok((old, true)), added, old_len)
            })
        });
        match r.unwrap_or(Err(KErr::Full)) {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok((old, changed)) => {
                // The server holds the string raw from here on, changed or not.
                self.mark_raw(&key);
                self.mark_grown(&key, before);
                if !changed {
                    self.prop = Prop::Nothing;
                }
                Done::reply(int(i64::from(old)))
            }
        }
    }

    /// The subcommands of a `BITFIELD`, all read before any is run.
    fn fields(
        &mut self,
        spec: &BitfieldSpec,
        bitmaps: &BitmapSpec,
        canon: &str,
        args: &[Bytes],
    ) -> Result<Vec<Field>, Done> {
        let mut out = Vec::new();
        let mut overflow = Overflow::Wrap;
        let mut i = 2;
        while i < args.len() {
            let sub = upper(arg(args, i));
            let need = match sub.as_str() {
                "GET" => 2,
                "SET" | "INCRBY" => 3,
                "OVERFLOW" => 1,
                _ => 0,
            };
            if need == 0 || i + need >= args.len() {
                let syntax = self.p.errors.syntax.clone();
                return Err(self.berr(&syntax, canon, args));
            }
            if need == 1 {
                overflow = match upper(arg(args, i + 1)).as_str() {
                    "WRAP" => Overflow::Wrap,
                    "SAT" => Overflow::Sat,
                    "FAIL" => Overflow::Fail,
                    _ => return Err(self.berr(&spec.bad_overflow, canon, args)),
                };
                i += 2;
                continue;
            }
            let Some((signed, width)) = field_type(arg(args, i + 1)) else {
                return Err(self.berr(&spec.bad_type, canon, args));
            };
            let Some(offset) = field_offset(arg(args, i + 2), width) else {
                return Err(self.berr(&bitmaps.bad_offset, canon, args));
            };
            let op = if need == 2 {
                FieldOp::Get
            } else {
                let Some(v) = parse_int(arg(args, i + 3)) else {
                    let not_integer = self.p.errors.not_integer.clone();
                    return Err(self.berr(&not_integer, canon, args));
                };
                if sub == "SET" {
                    FieldOp::Set(v)
                } else {
                    FieldOp::Incr(v)
                }
            };
            out.push(Field {
                op,
                signed,
                width,
                offset,
                overflow,
            });
            i += need + 1;
        }
        Ok(out)
    }

    fn bitfield(
        &mut self,
        spec: &BitfieldSpec,
        bitmaps: &BitmapSpec,
        canon: &str,
        args: &[Bytes],
    ) -> Done {
        let fields = match self.fields(spec, bitmaps, canon, args) {
            Ok(f) => f,
            Err(d) => return d,
        };
        // The bytes a write reaches: the string is grown to them before anything runs.
        let need = fields
            .iter()
            .filter(|f| f.writes())
            .map(|f| (f.offset + u64::from(f.width)).div_ceil(8))
            .max();
        if need.is_some() && canon == "bitfield_ro" {
            return self.berr(&spec.read_only, canon, args);
        }
        let key = arg(args, 1).to_vec();
        let current = match self.bytes_at(&key) {
            Ok(b) => b,
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
        };
        let replies = |out: Vec<Option<i128>>| {
            Done::reply(super::Reply::V(Value::Array(
                out.into_iter()
                    .map(|v| {
                        v.and_then(|v| i64::try_from(v).ok())
                            .map_or(Value::Null, Value::Integer)
                    })
                    .collect(),
            )))
        };
        let Some(need) = need else {
            let mut b = current.unwrap_or_default().to_vec();
            self.prop = Prop::Nothing;
            return replies(fields.iter().map(|f| f.apply(&mut b).0).collect());
        };
        let need = usize::try_from(need).unwrap_or(usize::MAX);
        let old_len = current.map(|b| b.len());
        let grow = need.saturating_sub(old_len.unwrap_or(0));
        let db = self.db;
        let before = self.string_before(&key);
        let r = self.view(|v| {
            v.update_slot(db, &key, grow, |slot| {
                let fresh = slot.is_none();
                let mut current = match slot.as_ref().map(|s| &s.data) {
                    None => Vec::new(),
                    Some(Stored::Str(b)) => b.to_vec(),
                    Some(_) => return (Err(KErr::WrongType), 0, 0),
                };
                let old = current.len();
                let grown = fresh || need > old;
                if current.len() < need {
                    current.resize(need, 0);
                }
                let mut changed = grown;
                let out: Vec<Option<i128>> = fields
                    .iter()
                    .map(|f| {
                        let (reply, wrote) = f.apply(&mut current);
                        changed |= wrote;
                        reply
                    })
                    .collect();
                let added = current.len();
                let data = Stored::Str(Bytes::from(current));
                match slot {
                    Some(s) => s.data = data,
                    None => {
                        *slot = Some(Slot {
                            data,
                            expire_at_ms: None,
                        });
                    }
                }
                (Ok((out, changed)), added, old)
            })
        });
        match r.unwrap_or(Err(KErr::Full)) {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok((out, changed)) => {
                self.mark_raw(&key);
                self.mark_grown(&key, before);
                if !changed {
                    self.prop = Prop::Nothing;
                }
                replies(out)
            }
        }
    }

    fn bitcount(&mut self, canon: &str, args: &[Bytes]) -> Done {
        let range = match args.len() {
            2 => None,
            4 | 5 => {
                let (Some(s), Some(e)) = (parse_int(arg(args, 2)), parse_int(arg(args, 3))) else {
                    let spec = self.p.errors.not_integer.clone();
                    return self.berr(&spec, canon, args);
                };
                let unit = match args.get(4).map(|u| upper(u)).as_deref() {
                    None | Some("BYTE") => Unit::Byte,
                    Some("BIT") => Unit::Bit,
                    Some(_) => {
                        let spec = self.p.errors.syntax.clone();
                        return self.berr(&spec, canon, args);
                    }
                };
                Some((s, e, unit))
            }
            _ => {
                let spec = self.p.errors.syntax.clone();
                return self.berr(&spec, canon, args);
            }
        };
        match self.bytes_at(arg(args, 1)) {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(b) => {
                let b = b.unwrap_or_default();
                let range = match range {
                    Some((s, e, unit)) => bit_range(s, e, unit, b.len()),
                    None => {
                        (!b.is_empty()).then(|| (0, u64::try_from(b.len()).unwrap_or(0) * 8 - 1))
                    }
                };
                let n = range.map_or(0, |(first, last)| ones(&b, first, last));
                Done::reply(count(usize::try_from(n).unwrap_or(usize::MAX)))
            }
        }
    }

    fn bitpos(&mut self, spec: &BitmapSpec, canon: &str, args: &[Bytes]) -> Done {
        let want = match parse_int(arg(args, 2)) {
            Some(0) => 0u8,
            Some(1) => 1,
            Some(_) => return self.berr(&spec.bad_bit_argument, canon, args),
            None => {
                let spec = self.p.errors.not_integer.clone();
                return self.berr(&spec, canon, args);
            }
        };
        if args.len() > 6 {
            let spec = self.p.errors.syntax.clone();
            return self.berr(&spec, canon, args);
        }
        let mut unit = Unit::Byte;
        let mut start = 0i64;
        let mut end = -1i64;
        let end_given = args.len() > 4;
        if args.len() > 3 {
            let Some(s) = parse_int(arg(args, 3)) else {
                let spec = self.p.errors.not_integer.clone();
                return self.berr(&spec, canon, args);
            };
            start = s;
        }
        if args.len() > 5 {
            unit = match upper(arg(args, 5)).as_str() {
                "BYTE" => Unit::Byte,
                "BIT" => Unit::Bit,
                _ => {
                    let spec = self.p.errors.syntax.clone();
                    return self.berr(&spec, canon, args);
                }
            };
        }
        if end_given {
            let Some(e) = parse_int(arg(args, 4)) else {
                let spec = self.p.errors.not_integer.clone();
                return self.berr(&spec, canon, args);
            };
            end = e;
        }
        let b = match self.bytes_at(arg(args, 1)) {
            Err(e) => return Done::reply(self.kerr(e, canon, args)),
            Ok(None) => return Done::reply(int(if want == 1 { -1 } else { 0 })),
            Ok(Some(b)) => b,
        };
        let Some((first, last)) = bit_range(start, end, unit, b.len()) else {
            return Done::reply(int(-1));
        };
        let at = find(&b, want, first, last);
        let n = match at {
            Some(at) => i64::try_from(at).unwrap_or(i64::MAX),
            // A clear bit is looked for past the end of the value unless the end was given.
            None if want == 0 && !end_given => {
                i64::try_from(b.len()).map_or(i64::MAX, |n| n.saturating_mul(8))
            }
            None => -1,
        };
        Done::reply(int(n))
    }

    fn bitop(&mut self, spec: &BitmapSpec, canon: &str, args: &[Bytes]) -> Done {
        let name = upper(arg(args, 1));
        let op = match name.as_str() {
            "AND" => Op::And,
            "OR" => Op::Or,
            "XOR" => Op::Xor,
            "NOT" => Op::Not,
            "DIFF" => Op::Diff,
            "DIFF1" => Op::Diff1,
            "ANDOR" => Op::AndOr,
            "ONE" => Op::One,
            _ => {
                let spec = self.p.errors.syntax.clone();
                return self.berr(&spec, canon, args);
            }
        };
        let keys = args.get(3..).unwrap_or(&[]);
        if matches!(op, Op::Not) && keys.len() != 1 {
            return self.berr(&spec.not_one_source, canon, args);
        }
        if matches!(op, Op::Diff | Op::Diff1 | Op::AndOr) && keys.len() < 2 {
            let spec = spec.too_few_sources.clone();
            let r = self.err_with(&spec, canon, args, vec![("arg", name)]);
            return Done::reply(r);
        }
        let mut sources = Vec::new();
        let mut len = 0usize;
        for (key, copies) in copies_that_count(op, keys) {
            match self.bytes_at(key) {
                Err(e) => return Done::reply(self.kerr(e, canon, args)),
                Ok(b) => {
                    let b = b.unwrap_or_default();
                    len = len.max(b.len());
                    sources.extend(std::iter::repeat_n(b, copies));
                }
            }
        }
        let out = combine(op, len, &sources);
        let db = self.db;
        let dest = arg(args, 2).to_vec();
        let r = self.view(|v| {
            if out.is_empty() {
                return v.del(db, &dest).map_err(|_| KErr::Full);
            }
            v.set_slot(
                db,
                &dest,
                Slot {
                    data: Stored::Str(Bytes::from(out)),
                    expire_at_ms: None,
                },
            )
            .map_err(|_| KErr::Full)?;
            Ok(true)
        });
        match r {
            Err(e) => Done::reply(self.kerr(e, canon, args)),
            Ok(changed) => {
                if changed {
                    self.mark_raw(&dest);
                } else {
                    self.prop = Prop::Nothing;
                }
                Done::reply(count(len))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const OPS: [Op; 8] = [
        Op::And,
        Op::Or,
        Op::Xor,
        Op::Not,
        Op::Diff,
        Op::Diff1,
        Op::AndOr,
        Op::One,
    ];

    /// The definition of each operation, bit by bit over every source as named.
    fn defined(op: Op, sources: &[Bytes]) -> Vec<u8> {
        let len = sources.iter().map(Bytes::len).max().unwrap_or(0);
        let bit = |s: &Bytes, i: usize| s.get(i / 8).is_some_and(|b| b >> (7 - i % 8) & 1 == 1);
        let mut out = vec![0u8; len];
        for i in 0..len * 8 {
            let set = |s: &[Bytes]| s.iter().filter(|s| bit(s, i)).count();
            let (first, others) = (bit(&sources[0], i), set(&sources[1..]));
            let result = match op {
                Op::And => set(sources) == sources.len(),
                Op::Or => set(sources) > 0,
                Op::Xor => set(sources) % 2 == 1,
                Op::Not => !first,
                Op::Diff => first && others == 0,
                Op::Diff1 => !first && others > 0,
                Op::AndOr => first && others > 0,
                Op::One => set(sources) == 1,
            };
            out[i / 8] |= u8::from(result) << (7 - i % 8);
        }
        out
    }

    proptest! {
        /// Leaving out copies of a key changes no result.
        #[test]
        fn bitop_with_repeated_keys(
            values in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..6), 4),
            named in proptest::collection::vec(0usize..4, 1..12),
        ) {
            let value = |k: &Bytes| Bytes::from(values[usize::from(k[0])].clone());
            let keys: Vec<Bytes> = named
                .iter()
                .map(|&k| Bytes::from(vec![u8::try_from(k).unwrap()]))
                .collect();
            for op in OPS {
                let keys = if matches!(op, Op::Not) { &keys[..1] } else { &keys[..] };
                let every: Vec<Bytes> = keys.iter().map(value).collect();
                let len = every.iter().map(Bytes::len).max().unwrap_or(0);
                let counted: Vec<Bytes> = copies_that_count(op, keys)
                    .into_iter()
                    .flat_map(|(k, n)| std::iter::repeat_n(value(k), n))
                    .collect();
                prop_assert!(counted.len() <= 9, "at most two copies of a key after the first");
                prop_assert_eq!(combine(op, len, &counted), defined(op, &every));
            }
        }
    }
}
