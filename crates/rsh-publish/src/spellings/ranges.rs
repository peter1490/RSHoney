//! Address ranges: `198.51.100.1-20`, `198.51.100.1-198.51.100.20`, the octet ranges of
//! `nmap` (`198.51.100-102.*`) and IPv6 ranges. A range that holds a protected address is
//! one.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;

use super::{Form, Holds, runs, trim_dots};

/// Longest run looked at as a range.
const MAX_RANGE: usize = 128;

/// Whether any address from `low` to `high` (inclusive) of a `width`-bit space is protected,
/// asked block by block.
fn holds_between(low: u128, high: u128, width: u32, holds: &dyn Fn(u128, u8) -> bool) -> bool {
    let (mut at, high) = (low.min(high), low.max(high));
    loop {
        // The largest block that starts here and ends inside the range.
        let align = if at == 0 {
            width
        } else {
            at.trailing_zeros().min(width)
        };
        let room = high.saturating_sub(at).saturating_add(1);
        let fit = if room == 0 {
            width
        } else {
            127u32.saturating_sub(room.leading_zeros()).min(width)
        };
        let bits = align.min(fit);
        let prefix = u8::try_from(width.saturating_sub(bits)).unwrap_or(0);
        if holds(at, prefix) {
            return true;
        }
        let size = 1u128.checked_shl(bits).unwrap_or(u128::MAX);
        match at.checked_add(size) {
            Some(next) if next <= high => at = next,
            _ => return false,
        }
    }
}

fn v4_between(low: Ipv4Addr, high: Ipv4Addr, holds: Holds<'_>) -> bool {
    holds_between(
        u128::from(u32::from(low)),
        u128::from(u32::from(high)),
        32,
        &|a, prefix| {
            u32::try_from(a).is_ok_and(|a| holds(IpAddr::V4(a.into()), prefix, Form::Plain))
        },
    )
}

fn v6_between(low: Ipv6Addr, high: Ipv6Addr, holds: Holds<'_>) -> bool {
    holds_between(u128::from(low), u128::from(high), 128, &|a, prefix| {
        holds(IpAddr::V6(a.into()), prefix, Form::Plain)
    })
}

/// One octet of an `nmap` target: `7`, `1-20`, `-20`, `20-` or `*`; with the lowest and
/// highest it covers, and whether it is a range.
fn octet(part: &str) -> Option<(u8, u8, bool)> {
    let number = |s: &str| {
        (!s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u8>().ok())
            .flatten()
    };
    if part == "*" {
        return Some((0, 255, true));
    }
    match part.split_once('-') {
        None => number(part).map(|n| (n, n, false)),
        Some((low, high)) => {
            let low = if low.is_empty() { 0 } else { number(low)? };
            let high = if high.is_empty() { 255 } else { number(high)? };
            (low <= high).then_some((low, high, true))
        }
    }
}

/// The lowest and highest address an IPv4 range written as `t` covers.
fn v4_range(t: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if let Some((low, high)) = t.split_once('-')
        && let (Ok(low), Ok(high)) = (low.parse::<Ipv4Addr>(), high.parse::<Ipv4Addr>())
    {
        return Some((low, high));
    }
    let mut parts = t.split('.');
    let mut low = [0u8; 4];
    let mut high = [0u8; 4];
    let mut ranged = false;
    for (i, (l, h)) in low.iter_mut().zip(high.iter_mut()).enumerate() {
        let (from, to, range) = octet(parts.next()?)?;
        // The first octet is a number: `*.*.*.*` names nothing.
        if i == 0 && range {
            return None;
        }
        *l = from;
        *h = to;
        ranged |= range;
    }
    (parts.next().is_none() && ranged).then(|| (low.into(), high.into()))
}

/// The ends of an IPv6 range `t`: two addresses, or an address and the last group.
fn v6_range(t: &str) -> Option<(Ipv6Addr, Ipv6Addr)> {
    let (low, high) = t.split_once('-')?;
    let low: Ipv6Addr = low.parse().ok()?;
    if let Ok(high) = high.parse::<Ipv6Addr>() {
        return Some((low, high));
    }
    if high.is_empty() || high.len() > 4 || !high.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let group = u16::from_str_radix(high, 16).ok()?;
    let mut segments = low.segments();
    *segments.last_mut()? = group;
    Some((low, segments.into()))
}

pub(super) fn ranges(text: &str, holds: Holds<'_>, out: &mut Vec<Range<usize>>) {
    for (at, run) in runs(text, |b| {
        b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'*')
    }) {
        let (at, t) = trim_dots(at, run);
        let t = t.trim_end_matches('-');
        if t.len() > MAX_RANGE || !t.contains(['-', '*']) {
            continue;
        }
        if v4_range(t).is_some_and(|(low, high)| v4_between(low, high, holds)) {
            out.push(at..at.saturating_add(t.len()));
        }
    }
    for (at, run) in runs(text, |b| b.is_ascii_hexdigit() || matches!(b, b':' | b'-')) {
        let t = run.trim_matches('-');
        let at = at.saturating_add(run.len().saturating_sub(run.trim_start_matches('-').len()));
        if t.len() > MAX_RANGE || !t.contains('-') || t.matches(':').count() < 2 {
            continue;
        }
        if v6_range(t).is_some_and(|(low, high)| v6_between(low, high, holds)) {
            out.push(at..at.saturating_add(t.len()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::cell::RefCell;

    #[test]
    fn a_range_is_cut_into_blocks_that_cover_it_exactly() {
        for (low, high) in [
            (0u32, 0),
            (0, u32::MAX),
            (1, 1),
            (1, 30),
            (0xc633_6401, 0xc633_6414),
            (u32::MAX - 5, u32::MAX),
        ] {
            let seen = RefCell::new(Vec::new());
            let found = holds_between(u128::from(low), u128::from(high), 32, &|a, p| {
                seen.borrow_mut().push((a, p));
                false
            });
            assert!(!found);
            let mut next = u128::from(low);
            for (a, p) in seen.borrow().iter() {
                assert_eq!(*a, next, "{low}-{high}");
                let size = 1u128 << (32 - u32::from(*p));
                assert_eq!(a % size, 0, "aligned");
                next = a + size;
            }
            assert_eq!(next, u128::from(high) + 1, "{low}-{high}");
        }
    }

    proptest! {
        #[test]
        fn any_range_is_cut_without_a_panic(low in any::<u128>(), high in any::<u128>()) {
            let asked = std::cell::Cell::new(0u32);
            holds_between(low, high, 128, &|_, _| {
                asked.set(asked.get() + 1);
                false
            });
            prop_assert!(asked.get() <= 256, "{}", asked.get());
        }

        #[test]
        fn any_text_is_scanned_without_a_panic(t in "[0-9a-f:.\\-* ]{0,80}") {
            let mut out = Vec::new();
            ranges(&t, &|_, _, _| true, &mut out);
            for r in out {
                prop_assert!(t.get(r).is_some());
            }
        }
    }
}
