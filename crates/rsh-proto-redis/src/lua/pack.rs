//! `cmsgpack` and `struct`: the two binary libraries of the sandbox. The errors are the
//! persona's; what is not reproduced is a miss.

use super::interp::{Fail, Interp, Run, STEP_BYTES};
use super::stdlib::Args;
use super::value::{Table, Val};
use crate::data_types::{LuaLibrarySpec, LuaStructSpec};

/// Deepest nesting read by `cmsgpack.unpack`: deeper input is not answered.
const MAX_DECODE_DEPTH: u32 = 100;
/// Longest integer of `struct`, `MAXINTSIZE`.
const MAX_INT_SIZE: usize = 32;

/// The texts of the libraries, or a miss.
pub(super) fn texts<'a>(it: &Interp<'a>) -> Run<&'a LuaLibrarySpec> {
    it.spec.functions.as_ref().ok_or(Fail::Unsupported)
}

// MessagePack ---------------------------------------------------------------------------------

/// `head` with `n` in its smallest form of one, two or four bytes, `n` of which fits.
fn sized(out: &mut Vec<u8>, n: usize, [one, two, four]: [Option<u8>; 3]) {
    match (u8::try_from(n), u16::try_from(n), one, two) {
        (Ok(n), _, Some(h), _) => out.extend_from_slice(&[h, n]),
        (_, Ok(n), _, Some(h)) => {
            out.push(h);
            out.extend_from_slice(&n.to_be_bytes());
        }
        _ => {
            if let Some(h) = four {
                out.push(h);
                out.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes());
            }
        }
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn integer(out: &mut Vec<u8>, n: i64) {
    match n {
        0..=127 => out.push(n as u8),
        128..=0xff => out.extend_from_slice(&[0xcc, n as u8]),
        0x100..=0xffff => {
            out.push(0xcd);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xce);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        0x1_0000_0000.. => {
            out.push(0xcf);
            out.extend_from_slice(&n.to_be_bytes());
        }
        -32..=-1 => out.push(n as u8),
        -128..=-33 => out.extend_from_slice(&[0xd0, n as u8]),
        -32768..=-129 => {
            out.push(0xd1);
            out.extend_from_slice(&(n as i16).to_be_bytes());
        }
        -2_147_483_648..=-32769 => {
            out.push(0xd2);
            out.extend_from_slice(&(n as i32).to_be_bytes());
        }
        _ => {
            out.push(0xd3);
            out.extend_from_slice(&n.to_be_bytes());
        }
    }
}

#[allow(clippy::cast_possible_truncation, clippy::float_cmp)]
fn number(out: &mut Vec<u8>, n: f64) {
    // An integer that a signed 64 bits hold, as `IS_INT64_EQUIVALENT` decides it.
    const EDGE: f64 = 9_223_372_036_854_775_808.0;
    if n.is_finite() && n.fract() == 0.0 && (-EDGE..EDGE).contains(&n) {
        integer(out, n as i64);
    } else if f64::from(n as f32) == n {
        out.push(0xca);
        out.extend_from_slice(&(n as f32).to_be_bytes());
    } else if n.is_nan() && n.is_sign_negative() {
        // `0/0` on the reference's processor.
        out.push(0xcb);
        out.extend_from_slice(&n.to_be_bytes());
    } else {
        out.push(0xcb);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn encode(it: &mut Interp<'_>, v: &Val, out: &mut Vec<u8>, level: u32, max: u32) -> Run<()> {
    it.step(1)?;
    if out.len() > it.room() {
        return Err(Fail::Budget);
    }
    match v {
        Val::Bool(b) => out.push(if *b { 0xc3 } else { 0xc2 }),
        Val::Num(n) => number(out, *n),
        Val::Str(s) => {
            it.scan(s.len())?;
            if s.len() < 32 {
                out.push(0xa0 | u8::try_from(s.len()).unwrap_or(0));
            } else {
                sized(out, s.len(), [Some(0xd9), Some(0xda), Some(0xdb)]);
            }
            out.extend_from_slice(s);
        }
        Val::Table(t) if level < max => table(it, *t, out, level, max)?,
        _ => out.push(0xc0),
    }
    Ok(())
}

fn table(it: &mut Interp<'_>, t: usize, out: &mut Vec<u8>, level: u32, max: u32) -> Run<()> {
    let table = it.get_table(t)?;
    if table.unordered {
        return Err(Fail::Unsupported);
    }
    let mut pairs = Vec::new();
    let mut key = Val::Nil;
    while let Ok((Some((k, v)), walked)) = table.next_counted(&key) {
        it.step(walked / 16)?;
        it.step(1)?;
        key = k.clone();
        pairs.push((k, v));
        it.charge(32)?;
    }
    // An array: exactly the keys from 1 to their number (strings that read as numbers too).
    let mut largest = 0.0f64;
    let array = pairs.iter().all(|(k, _)| {
        let Val::Num(n) = *k else {
            return false;
        };
        largest = largest.max(n);
        n > 0.0 && n.fract() == 0.0
    });
    #[allow(clippy::cast_precision_loss)]
    let array = array && largest == pairs.len() as f64;
    let count = pairs.len();
    let head: [u8; 3] = if array {
        [0x90, 0xdc, 0xdd]
    } else {
        [0x80, 0xde, 0xdf]
    };
    if count < 16 {
        out.push(head[0] | u8::try_from(count).unwrap_or(0));
    } else {
        sized(out, count, [None, Some(head[1]), Some(head[2])]);
    }
    if array {
        for i in 1..=count {
            #[allow(clippy::cast_precision_loss)]
            let v = it.get_table(t)?.get(&Val::Num(i as f64));
            encode(it, &v, out, level + 1, max)?;
        }
    } else {
        for (k, v) in pairs {
            encode(it, &k, out, level + 1, max)?;
            encode(it, &v, out, level + 1, max)?;
        }
    }
    Ok(())
}

/// Why an object does not read.
enum Cut {
    Missing,
    Bad,
    Other(Fail),
}

impl From<Fail> for Cut {
    fn from(f: Fail) -> Self {
        Cut::Other(f)
    }
}

fn take<'a>(data: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8], Cut> {
    let part = at
        .checked_add(n)
        .and_then(|end| data.get(*at..end))
        .ok_or(Cut::Missing)?;
    *at += n;
    Ok(part)
}

fn unsigned(data: &[u8], at: &mut usize, n: usize) -> Result<u64, Cut> {
    Ok(take(data, at, n)?
        .iter()
        .fold(0u64, |v, &c| (v << 8) | u64::from(c)))
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]
fn decode(it: &mut Interp<'_>, data: &[u8], at: &mut usize, depth: u32) -> Result<Val, Cut> {
    it.step(1)?;
    if depth > MAX_DECODE_DEPTH {
        return Err(Cut::Other(Fail::Unsupported));
    }
    let head = take(data, at, 1)?.first().copied().unwrap_or(0);
    let length = |data: &[u8], at: &mut usize, n: usize| {
        usize::try_from(unsigned(data, at, n)?).map_err(|_| Cut::Missing)
    };
    Ok(match head {
        0x00..=0x7f => Val::Num(f64::from(head)),
        0xe0..=0xff => Val::Num(f64::from(head as i8)),
        0xc0 => Val::Nil,
        0xc2 => Val::Bool(false),
        0xc3 => Val::Bool(true),
        0xcc => Val::Num(unsigned(data, at, 1)? as f64),
        0xcd => Val::Num(unsigned(data, at, 2)? as f64),
        0xce => Val::Num(unsigned(data, at, 4)? as f64),
        0xcf => Val::Num(unsigned(data, at, 8)? as f64),
        0xd0 => Val::Num(f64::from(unsigned(data, at, 1)? as u8 as i8)),
        0xd1 => Val::Num(f64::from(unsigned(data, at, 2)? as u16 as i16)),
        0xd2 => Val::Num(f64::from(unsigned(data, at, 4)? as u32 as i32)),
        0xd3 => Val::Num(unsigned(data, at, 8)? as i64 as f64),
        0xca => Val::Num(f64::from(f32::from_bits(unsigned(data, at, 4)? as u32))),
        0xcb => Val::Num(f64::from_bits(unsigned(data, at, 8)?)),
        0xa0..=0xbf | 0xd9..=0xdb | 0xc4..=0xc6 => {
            let n = match head {
                0xd9 | 0xc4 => length(data, at, 1)?,
                0xda | 0xc5 => length(data, at, 2)?,
                0xdb | 0xc6 => length(data, at, 4)?,
                _ => usize::from(head & 0x1f),
            };
            let s = take(data, at, n)?;
            it.scan(s.len())?;
            it.string(s)?
        }
        0x90..=0x9f | 0xdc | 0xdd | 0x80..=0x8f | 0xde | 0xdf => {
            let map = matches!(head, 0x80..=0x8f | 0xde | 0xdf);
            let n = match head {
                0xdc | 0xde => length(data, at, 2)?,
                0xdd | 0xdf => length(data, at, 4)?,
                _ => usize::from(head & 0x0f),
            };
            let id = it.table(Table::default())?;
            for i in 0..n {
                let key = if map {
                    decode(it, data, at, depth + 1)?
                } else {
                    Val::Num((i + 1) as f64)
                };
                let value = decode(it, data, at, depth + 1)?;
                it.set_raw(id, &key, value)?;
            }
            Val::Table(id)
        }
        _ => return Err(Cut::Bad),
    })
}

/// The values of `data` from `offset`, at most `limit` of them; with neither, all of them.
/// Otherwise the offset of what is left (-1: nothing) comes first.
fn unpack(it: &mut Interp<'_>, data: &[u8], limit: i64, offset: i64) -> Run<Vec<Val>> {
    let spec = &texts(it)?.msgpack;
    let refused = |it: &Interp<'_>, template: &str| {
        let (offset, length) = (offset.to_string(), data.len().to_string());
        it.raise(&super::fill(
            template,
            &[("offset", offset.as_bytes()), ("length", length.as_bytes())],
        ))
    };
    let (Ok(limit), Ok(offset)) = (usize::try_from(limit), usize::try_from(offset)) else {
        return Err(refused(it, &spec.request));
    };
    if offset > data.len() {
        return Err(refused(it, &spec.offset));
    }
    let all = limit == 0 && offset == 0;
    let mut at = offset;
    let mut out = Vec::new();
    while at < data.len() && (all || out.len() < limit) {
        match decode(it, data, &mut at, 0) {
            Ok(v) => out.push(v),
            Err(Cut::Other(f)) => return Err(f),
            Err(cut) => {
                let message = match cut {
                    Cut::Missing => &spec.missing,
                    _ => &spec.bad,
                };
                return Err(it.raise(message.as_bytes()));
            }
        }
        // As many values as a script may return at once.
        if out.len() > 7999 {
            return Err(Fail::Unsupported);
        }
    }
    if !all {
        #[allow(clippy::cast_precision_loss)]
        let next = if at >= data.len() { -1.0 } else { at as f64 };
        out.insert(0, Val::Num(next));
    }
    Ok(out)
}

/// `cmsgpack.name`; `args` as the script gave them.
pub(super) fn cmsgpack(it: &mut Interp<'_>, name: &str, args: &Args<'_>) -> Run<Vec<Val>> {
    let spec = &texts(it)?.msgpack;
    match name {
        "pack" => {
            if args.count() == 0 {
                return Err(args.bad_at(it, 0, spec.empty.as_bytes()));
            }
            let mut out = Vec::new();
            for i in 0..args.count() {
                encode(it, &args.get(i), &mut out, 0, spec.max_depth)?;
            }
            Ok(vec![it.string(&out)?])
        }
        "unpack" => {
            let data = args.string(it, 0)?;
            unpack(it, &data, 0, 0)
        }
        "unpack_one" => {
            let data = args.string(it, 0)?;
            let offset = args.integer(it, 1, Some(0))?;
            unpack(it, &data, 1, offset)
        }
        "unpack_limit" => {
            let data = args.string(it, 0)?;
            let limit = args.integer(it, 1, None)?;
            let offset = args.integer(it, 2, Some(0))?;
            unpack(it, &data, limit, offset)
        }
        _ => Err(Fail::Unsupported),
    }
}

// `struct` ------------------------------------------------------------------------------------

/// How `struct` reads its format.
struct Layout {
    big: bool,
    align: usize,
}

/// The digits at `at`, `default` without one.
fn digits(format: &[u8], at: &mut usize, default: usize) -> Run<usize> {
    let mut found = None;
    while let Some(d) = format.get(*at).filter(|d| d.is_ascii_digit()) {
        *at += 1;
        let v: usize = found.unwrap_or(0);
        found = Some(
            v.checked_mul(10)
                .and_then(|v| v.checked_add(usize::from(d - b'0')))
                .filter(|&v| v <= 1 << 24)
                .ok_or(Fail::Unsupported)?,
        );
    }
    Ok(found.unwrap_or(default))
}

/// The size of one item of `option` (`optsize`), and whether the format had a number for it.
fn item_size(
    it: &Interp<'_>,
    spec: &LuaStructSpec,
    option: u8,
    format: &[u8],
    at: &mut usize,
) -> Run<usize> {
    Ok(match option {
        b'B' | b'b' | b'x' => 1,
        b'H' | b'h' => 2,
        b'L' | b'l' | b'T' | b'd' => 8,
        b'f' => 4,
        b'c' => digits(format, at, 1)?,
        b'i' | b'I' => {
            let size = digits(format, at, 4)?;
            if size > MAX_INT_SIZE {
                let (size, limit) = (size.to_string(), MAX_INT_SIZE.to_string());
                return Err(it.raise(&super::fill(
                    &spec.integral,
                    &[("size", size.as_bytes()), ("limit", limit.as_bytes())],
                )));
            }
            size
        }
        _ => 0,
    })
}

/// The bytes of padding before an item (`gettoalign`).
fn padding(len: usize, layout: &Layout, option: u8, size: usize) -> usize {
    if size == 0 || option == b'c' {
        return 0;
    }
    let size = size.min(layout.align);
    size.wrapping_sub(len & size.wrapping_sub(1)) & size.wrapping_sub(1)
}

/// What an option that is no item does (`controloptions`).
fn control(
    it: &Interp<'_>,
    args: &Args<'_>,
    spec: &LuaStructSpec,
    option: u8,
    format: &[u8],
    at: &mut usize,
    layout: &mut Layout,
) -> Run<()> {
    match option {
        b' ' => {}
        b'>' => layout.big = true,
        b'<' => layout.big = false,
        b'!' => {
            let align = digits(format, at, 8)?;
            if !align.is_power_of_two() {
                let align = align.to_string();
                return Err(it.raise(&super::fill(
                    &spec.alignment,
                    &[("align", align.as_bytes())],
                )));
            }
            layout.align = align;
        }
        other => {
            let message = super::fill(&spec.option, &[("option", &[other])]);
            return Err(args.bad_at(it, 1, &message));
        }
    }
    Ok(())
}

fn pack(it: &mut Interp<'_>, args: &Args<'_>, spec: &LuaStructSpec) -> Run<Vec<Val>> {
    let format = args.string(it, 0)?;
    it.scan(format.len())?;
    let mut layout = Layout {
        big: false,
        align: 1,
    };
    let (mut at, mut arg, mut out) = (0, 1usize, Vec::new());
    while let Some(&option) = format.get(at) {
        at += 1;
        it.step(1)?;
        let mut size = item_size(it, spec, option, &format, &mut at)?;
        let pad = padding(out.len(), &layout, option, size);
        if out.len().saturating_add(pad).saturating_add(size) > it.room() {
            return Err(Fail::Budget);
        }
        out.resize(out.len() + pad, 0);
        match option {
            b'b' | b'B' | b'h' | b'H' | b'l' | b'L' | b'T' | b'i' | b'I' => {
                let n = number_at(it, args, arg)?;
                arg += 1;
                if !n.is_finite() || n.abs() >= 1.8e19 {
                    return Err(Fail::Unsupported);
                }
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let value = if n < 0.0 { n as i64 as u64 } else { n as u64 };
                let mut bytes: Vec<u8> = (0..size)
                    .map(|i| {
                        let shift = u32::try_from(i.saturating_mul(8)).unwrap_or(u32::MAX);
                        value.checked_shr(shift).unwrap_or(0).to_le_bytes()[0]
                    })
                    .collect();
                if layout.big {
                    bytes.reverse();
                }
                out.extend_from_slice(&bytes);
            }
            b'x' => out.push(0),
            b'f' | b'd' => {
                let n = number_at(it, args, arg)?;
                arg += 1;
                #[allow(clippy::cast_possible_truncation)]
                let mut bytes = if option == b'f' {
                    (n as f32).to_le_bytes().to_vec()
                } else {
                    n.to_le_bytes().to_vec()
                };
                if layout.big {
                    bytes.reverse();
                }
                out.extend_from_slice(&bytes);
            }
            b'c' | b's' => {
                let s = args.string(it, arg)?;
                arg += 1;
                // The reference numbers this refusal as the argument after it.
                if size == 0 {
                    size = s.len();
                }
                let Some(part) = s.get(..size) else {
                    return Err(args.bad_at(it, arg + 1, spec.string_short.as_bytes()));
                };
                it.scan(part.len())?;
                out.extend_from_slice(part);
                if option == b's' {
                    out.push(0);
                }
            }
            _ => control(it, args, spec, option, &format, &mut at, &mut layout)?,
        }
    }
    Ok(vec![it.string(&out)?])
}

/// The number `pack` writes. The reference puts a `nil` after the arguments before it reads
/// them, so the first one that is missing is that.
fn number_at(it: &mut Interp<'_>, args: &Args<'_>, i: usize) -> Run<f64> {
    if i < args.count() {
        return args.number(it, i);
    }
    if i > args.count() {
        return Err(Fail::Unsupported);
    }
    let spec = &it.spec.runtime;
    let message = super::fill(
        &spec.expected_got,
        &[("expected", b"number"), ("got", b"nil")],
    );
    Err(args.bad(it, i, &message))
}

/// The number a `size`-byte integer is (`getinteger`).
#[allow(clippy::cast_precision_loss, clippy::cast_possible_wrap)]
fn read_integer(bytes: &[u8], big: bool, signed: bool) -> f64 {
    let mut value = 0u64;
    let size = bytes.len();
    for i in 0..size {
        let byte = if big {
            bytes.get(i)
        } else {
            bytes.get(size - 1 - i)
        };
        value = (value << 8) | u64::from(byte.copied().unwrap_or(0));
    }
    if !signed {
        return value as f64;
    }
    if size > 0 && size < 8 {
        let mask = u64::MAX << (size * 8 - 1);
        if value & mask != 0 {
            value |= mask;
        }
    }
    value as i64 as f64
}

fn unpack_struct(it: &mut Interp<'_>, args: &Args<'_>, spec: &LuaStructSpec) -> Run<Vec<Val>> {
    let format = args.string(it, 0)?;
    let data = args.string(it, 1)?;
    it.scan(format.len())?;
    let start = args.integer(it, 2, Some(1))?;
    let Some(mut pos) = usize::try_from(start).ok().and_then(|p| p.checked_sub(1)) else {
        return Err(args.bad_at(it, 3, spec.offset.as_bytes()));
    };
    let mut layout = Layout {
        big: false,
        align: 1,
    };
    let mut at = 0;
    let mut out: Vec<Val> = Vec::new();
    while let Some(&option) = format.get(at) {
        at += 1;
        it.step(1)?;
        let mut size = item_size(it, spec, option, &format, &mut at)?;
        pos = pos.saturating_add(padding(pos, &layout, option, size));
        if pos.saturating_add(size) > data.len() {
            return Err(args.bad_at(it, 2, spec.short.as_bytes()));
        }
        if out.len() > 7999 {
            return Err(Fail::Unsupported);
        }
        let rest = data.get(pos..).unwrap_or(&[]);
        let part = rest.get(..size).unwrap_or(&[]);
        it.step(part.len() / STEP_BYTES)?;
        match option {
            b'b' | b'B' | b'h' | b'H' | b'l' | b'L' | b'T' | b'i' | b'I' => {
                out.push(Val::Num(read_integer(
                    part,
                    layout.big,
                    option.is_ascii_lowercase(),
                )));
            }
            b'x' => {}
            b'f' | b'd' => {
                let mut bytes = part.to_vec();
                if layout.big {
                    bytes.reverse();
                }
                let n = if option == b'f' {
                    bytes
                        .try_into()
                        .ok()
                        .map(|b| f64::from(f32::from_le_bytes(b)))
                } else {
                    bytes.try_into().ok().map(f64::from_le_bytes)
                };
                out.push(Val::Num(n.ok_or(Fail::Unsupported)?));
            }
            b'c' => {
                if size == 0 {
                    let Some(Val::Num(n)) = out.pop() else {
                        return Err(it.raise(spec.size.as_bytes()));
                    };
                    if !(0.0..=1e9).contains(&n) {
                        return Err(Fail::Unsupported);
                    }
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let n = n as usize;
                    if n > data.len().saturating_sub(pos) {
                        return Err(args.bad_at(it, 2, spec.short.as_bytes()));
                    }
                    size = n;
                }
                let part = rest.get(..size).unwrap_or(&[]);
                out.push(it.string(part)?);
            }
            b's' => {
                it.scan(rest.len())?;
                let Some(end) = rest.iter().position(|&c| c == 0) else {
                    return Err(it.raise(spec.unfinished.as_bytes()));
                };
                out.push(it.string(rest.get(..end).unwrap_or(&[]))?);
                size = end + 1;
            }
            _ => control(it, args, spec, option, &format, &mut at, &mut layout)?,
        }
        pos = pos.saturating_add(size);
    }
    #[allow(clippy::cast_precision_loss)]
    out.push(Val::Num(pos.saturating_add(1) as f64));
    Ok(out)
}

/// `struct.name`.
pub(super) fn structure(it: &mut Interp<'_>, name: &str, args: &Args<'_>) -> Run<Vec<Val>> {
    let spec = &texts(it)?.structure;
    match name {
        "pack" => pack(it, args, spec),
        "unpack" => unpack_struct(it, args, spec),
        "size" => {
            let format = args.string(it, 0)?;
            it.scan(format.len())?;
            let mut layout = Layout {
                big: false,
                align: 1,
            };
            let (mut at, mut total) = (0, 0usize);
            while let Some(&option) = format.get(at) {
                at += 1;
                it.step(1)?;
                let size = item_size(it, spec, option, &format, &mut at)?;
                if option == b's' || (option == b'c' && size == 0) {
                    let name: &[u8] = if option == b's' { b"s" } else { b"c0" };
                    let message = super::fill(&spec.unsized_option, &[("option", name)]);
                    return Err(args.bad_at(it, 1, &message));
                }
                total = total.saturating_add(padding(total, &layout, option, size));
                if !b"bBhHlLTiIxfdc".contains(&option) {
                    control(it, args, spec, option, &format, &mut at, &mut layout)?;
                }
                total = total.saturating_add(size);
            }
            #[allow(clippy::cast_precision_loss)]
            Ok(vec![Val::Num(total as f64)])
        }
        _ => Err(Fail::Unsupported),
    }
}
