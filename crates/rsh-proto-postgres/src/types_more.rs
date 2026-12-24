//! Binary forms of the remaining built-in types: geometric, network, `money`, bit strings,
//! ranges and multiranges, `pg_lsn`, `tid`, `xid8`, `jsonpath`, snapshots and the object
//! identifier types (`tsvector` and `tsquery` are in [`crate::textsearch`]).
//!
//! As in [`crate::types`], the binary form is a function of the text form. The values are
//! checked against pairs captured from a reference server
//! (`tests/fixtures/captured-postgres-18.7/binary-types.json`).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::types::text_to_binary;

/// Most bounds, points or ranges in one value (bounds work on recorded values).
const MAX_ITEMS: usize = 1 << 16;

/// Converts `s`, the text form of a value of type `oid`, to its binary send format.
pub(crate) fn to_binary(oid: u32, s: &str) -> Option<Vec<u8>> {
    match oid {
        // regproc, regprocedure, regoper, regoperator, regclass, regtype, regconfig,
        // regdictionary, regnamespace, regrole, regcollation: the object identifier. Only
        // the texts that carry it convert (`-` is zero, a number is itself): a name needs
        // the catalog, so a persona records its binary form.
        24 | 2202..=2206 | 3734 | 3769 | 4089 | 4096 | 4191 => {
            let oid = if s == "-" { 0 } else { s.parse::<u32>().ok()? };
            Some(oid.to_be_bytes().to_vec())
        }
        // txid_snapshot, pg_snapshot
        2970 | 5038 => snapshot(s),
        3614 => crate::textsearch::vector(s),
        3615 => crate::textsearch::query(s),
        // tid: block, offset
        27 => {
            let (block, offset) = s.strip_prefix('(')?.strip_suffix(')')?.split_once(',')?;
            let mut v = block.parse::<u32>().ok()?.to_be_bytes().to_vec();
            v.extend_from_slice(&offset.parse::<u16>().ok()?.to_be_bytes());
            Some(v)
        }
        // point, box, lseg: coordinates in order
        600 => doubles(&numbers(s)?, 2),
        601 | 603 => doubles(&numbers(s)?, 4),
        // line: A, B, C
        628 => doubles(&numbers(s.strip_prefix('{')?)?, 3),
        // circle: x, y, radius
        718 => doubles(&numbers(s.strip_prefix('<')?)?, 3),
        // path: closed flag, point count, points; polygon: point count, points
        602 => {
            let closed = match s.chars().next()? {
                '(' => 1u8,
                '[' => 0,
                _ => return None,
            };
            let mut v = vec![closed];
            v.extend_from_slice(&points(s)?);
            Some(v)
        }
        604 => points(s),
        // cidr, inet: family, mask bits, is-cidr, address length, address
        650 => inet(s, true),
        869 => inet(s, false),
        // macaddr8, macaddr
        774 => octets(s, 8),
        829 => octets(s, 6),
        // money (en_US formats only)
        790 => money(s).map(|v| v.to_be_bytes().to_vec()),
        // bit, varbit: length in bits, then the bits from the most significant end
        1560 | 1562 => bits(s),
        // pg_lsn: two hexadecimal halves
        3220 => {
            let (hi, lo) = s.split_once('/')?;
            let hex = |t: &str| u32::from_str_radix(t, 16).ok().map(u64::from);
            Some(((hex(hi)? << 32) | hex(lo)?).to_be_bytes().to_vec())
        }
        3904 => range(23, s),
        3906 => range(1700, s),
        3908 => range(1114, s),
        3910 => range(1184, s),
        3912 => range(1082, s),
        3926 => range(20, s),
        // jsonpath: version byte then text
        4072 => {
            let mut v = vec![1u8];
            v.extend_from_slice(s.as_bytes());
            Some(v)
        }
        4451 => multirange(23, s),
        4532 => multirange(1700, s),
        4533 => multirange(1114, s),
        4534 => multirange(1184, s),
        4535 => multirange(1082, s),
        4536 => multirange(20, s),
        // xid8
        5069 => s.parse::<u64>().ok().map(|v| v.to_be_bytes().to_vec()),
        _ => None,
    }
}

/// `xmin:xmax:xip,...`: the number of transactions in progress, the bounds, the list.
fn snapshot(s: &str) -> Option<Vec<u8>> {
    let (xmin, rest) = s.split_once(':')?;
    let (xmax, list) = rest.split_once(':')?;
    let id = |t: &str| t.parse::<u64>().ok().map(u64::to_be_bytes);
    let mut body = Vec::new();
    body.extend_from_slice(&id(xmin)?);
    body.extend_from_slice(&id(xmax)?);
    let mut count = 0usize;
    for xip in list.split(',').filter(|x| !x.is_empty()) {
        body.extend_from_slice(&id(xip)?);
        count += 1;
        if count > MAX_ITEMS {
            return None;
        }
    }
    let mut v = i32::try_from(count).ok()?.to_be_bytes().to_vec();
    v.append(&mut body);
    Some(v)
}

/// The numbers of a geometric value, without its punctuation.
fn numbers(s: &str) -> Option<Vec<f64>> {
    s.split(['(', ')', '[', ']', '<', '>', '{', '}', ','])
        .filter(|t| !t.is_empty())
        .take(MAX_ITEMS)
        .map(crate::types::parse_float)
        .collect()
}

fn doubles(values: &[f64], count: usize) -> Option<Vec<u8>> {
    (values.len() == count).then(|| values.iter().flat_map(|v| v.to_be_bytes()).collect())
}

fn points(s: &str) -> Option<Vec<u8>> {
    let n = numbers(s)?;
    if n.is_empty() || n.len() % 2 != 0 {
        return None;
    }
    let mut v = i32::try_from(n.len() / 2).ok()?.to_be_bytes().to_vec();
    v.extend(n.iter().flat_map(|x| x.to_be_bytes()));
    Some(v)
}

fn inet(s: &str, cidr: bool) -> Option<Vec<u8>> {
    let (address, mask) = match s.split_once('/') {
        Some((a, m)) => (a, Some(m.parse::<u8>().ok()?)),
        None => (s, None),
    };
    let (family, bytes) = if address.contains(':') {
        (3u8, address.parse::<Ipv6Addr>().ok()?.octets().to_vec())
    } else {
        (2u8, address.parse::<Ipv4Addr>().ok()?.octets().to_vec())
    };
    let full = u8::try_from(bytes.len() * 8).ok()?;
    let mask = mask.unwrap_or(full);
    if mask > full {
        return None;
    }
    let mut v = vec![
        family,
        mask,
        u8::from(cidr),
        u8::try_from(bytes.len()).ok()?,
    ];
    v.extend_from_slice(&bytes);
    Some(v)
}

fn octets(s: &str, count: usize) -> Option<Vec<u8>> {
    let v: Vec<u8> = s
        .split(':')
        .take(count + 1)
        .map(|p| {
            (p.len() == 2)
                .then(|| u8::from_str_radix(p, 16).ok())
                .flatten()
        })
        .collect::<Option<_>>()?;
    (v.len() == count).then_some(v)
}

/// `$1,234.56` / `-$5.10` to cents.
fn money(s: &str) -> Option<i64> {
    let (negative, body) = match s.strip_prefix('-') {
        Some(b) => (true, b),
        None => (false, s),
    };
    let (whole, cents) = body.strip_prefix('$')?.split_once('.')?;
    if whole.is_empty() || cents.len() != 2 {
        return None;
    }
    let mut value: i128 = 0;
    for c in whole.chars().filter(|c| *c != ',').chain(cents.chars()) {
        value = value
            .checked_mul(10)?
            .checked_add(i128::from(c.to_digit(10)?))?;
    }
    i64::try_from(if negative { -value } else { value }).ok()
}

fn bits(s: &str) -> Option<Vec<u8>> {
    let mut v = i32::try_from(s.len()).ok()?.to_be_bytes().to_vec();
    for chunk in s.as_bytes().chunks(8) {
        let mut byte = 0u8;
        for (i, c) in chunk.iter().enumerate() {
            match c {
                b'0' => {}
                b'1' => byte |= 0x80 >> i,
                _ => return None,
            }
        }
        v.push(byte);
    }
    Some(v)
}

/// A range bound at the start of `s`: its value (`None`: unbounded) and the rest.
fn bound(s: &str) -> Option<(Option<String>, &str)> {
    if let Some(quoted) = s.strip_prefix('"') {
        let mut value = String::new();
        let mut chars = quoted.char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            match c {
                '\\' => value.push(chars.next()?.1),
                // A doubled quote stands for one.
                '"' if chars.peek().is_some_and(|(_, n)| *n == '"') => {
                    chars.next();
                    value.push('"');
                }
                '"' => return Some((Some(value), quoted.get(i + 1..)?)),
                _ => value.push(c),
            }
        }
        return None;
    }
    let end = s.find([',', ')', ']']).unwrap_or(s.len());
    let value = s.get(..end)?;
    Some(((!value.is_empty()).then(|| value.to_owned()), s.get(end..)?))
}

/// One range at the start of `s`: its binary form and the rest.
fn range_at(elem: u32, s: &str) -> Option<(Vec<u8>, &str)> {
    const EMPTY: u8 = 0x01;
    const LOWER_INCLUSIVE: u8 = 0x02;
    const UPPER_INCLUSIVE: u8 = 0x04;
    const LOWER_UNBOUNDED: u8 = 0x08;
    const UPPER_UNBOUNDED: u8 = 0x10;
    if let Some(rest) = s.strip_prefix("empty") {
        return Some((vec![EMPTY], rest));
    }
    let lower_inclusive = match s.chars().next()? {
        '[' => true,
        '(' => false,
        _ => return None,
    };
    let (lower, rest) = bound(s.get(1..)?)?;
    let (upper, rest) = bound(rest.strip_prefix(',')?)?;
    let upper_inclusive = match rest.chars().next()? {
        ']' => true,
        ')' => false,
        _ => return None,
    };
    let mut flags = 0u8;
    match &lower {
        None => flags |= LOWER_UNBOUNDED,
        Some(_) if lower_inclusive => flags |= LOWER_INCLUSIVE,
        Some(_) => {}
    }
    match &upper {
        None => flags |= UPPER_UNBOUNDED,
        Some(_) if upper_inclusive => flags |= UPPER_INCLUSIVE,
        Some(_) => {}
    }
    let mut v = vec![flags];
    for value in [lower, upper].into_iter().flatten() {
        let b = text_to_binary(elem, value.as_bytes())?;
        v.extend_from_slice(&i32::try_from(b.len()).ok()?.to_be_bytes());
        v.extend_from_slice(&b);
    }
    Some((v, rest.get(1..)?))
}

fn range(elem: u32, s: &str) -> Option<Vec<u8>> {
    let (v, rest) = range_at(elem, s)?;
    rest.is_empty().then_some(v)
}

fn multirange(elem: u32, s: &str) -> Option<Vec<u8>> {
    let mut rest = s.strip_prefix('{')?.strip_suffix('}')?;
    let mut count = 0usize;
    let mut body = Vec::new();
    while !rest.is_empty() {
        let (r, after) = range_at(elem, rest)?;
        body.extend_from_slice(&i32::try_from(r.len()).ok()?.to_be_bytes());
        body.extend_from_slice(&r);
        count += 1;
        if count > MAX_ITEMS {
            return None;
        }
        rest = match after.strip_prefix(',') {
            Some(next) if !next.is_empty() => next,
            Some(_) => return None,
            None if after.is_empty() => after,
            None => return None,
        };
    }
    let mut v = i32::try_from(count).ok()?.to_be_bytes().to_vec();
    v.append(&mut body);
    Some(v)
}
