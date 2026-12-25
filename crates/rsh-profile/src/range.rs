//! One part of a body, asked for by a `Range`-like header (RFC 9110 §14.1.2).
//!
//! Which answer a server gives for which kind of request is profile data: this module only says
//! what kind a value is and which bytes it names.

use crate::spec::RangeAsk;

/// Longest header value read; a longer one asks for nothing.
const MAX_VALUE: usize = 256;

/// What a value asks of a body of `length` bytes, when it is `<unit>=` and one range: its kind
/// and, unless it lies past the end, the first and last byte it names. `None`: no unit of this
/// name, several ranges, or not a range at all (a last byte before the first among them).
#[must_use]
pub fn byte_range(value: &[u8], unit: &str, length: u64) -> Option<(RangeAsk, Option<(u64, u64)>)> {
    if value.len() > MAX_VALUE {
        return None;
    }
    let value = value.strip_prefix(unit.as_bytes())?.strip_prefix(b"=")?;
    let dash = value.iter().position(|&b| b == b'-')?;
    let (first, last) = (value.get(..dash)?, value.get(dash.checked_add(1)?..)?);
    let end = length.checked_sub(1);
    let past = Some((RangeAsk::Unsatisfiable, None));
    if first.is_empty() {
        let suffix = number(last)?;
        let Some(end) = end.filter(|_| suffix > 0) else {
            return past;
        };
        return Some(match length.checked_sub(suffix) {
            Some(from) => (RangeAsk::Suffix, Some((from, end))),
            None => (RangeAsk::SuffixPastStart, Some((0, end))),
        });
    }
    let first = number(first)?;
    if last.is_empty() {
        return match end.filter(|&end| first <= end) {
            Some(end) => Some((RangeAsk::Open, Some((first, end)))),
            None => past,
        };
    }
    let last = number(last)?;
    if last < first {
        return None;
    }
    match end.filter(|&end| first <= end) {
        Some(end) if last <= end => Some((RangeAsk::Closed, Some((first, last)))),
        Some(end) => Some((RangeAsk::ClosedPastEnd, Some((first, end)))),
        None => past,
    }
}

/// Decimal digits; a number too large for 64 bits reads as the largest.
fn number(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u64, |n, &b| {
        b.is_ascii_digit()
            .then(|| n.saturating_mul(10).saturating_add(u64::from(b - b'0')))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn kinds_and_bounds() {
        let ask = |v: &str| byte_range(v.as_bytes(), "bytes", 10);
        assert_eq!(ask("bytes=0-4"), Some((RangeAsk::Closed, Some((0, 4)))));
        assert_eq!(
            ask("bytes=2-99"),
            Some((RangeAsk::ClosedPastEnd, Some((2, 9))))
        );
        assert_eq!(ask("bytes=3-"), Some((RangeAsk::Open, Some((3, 9)))));
        assert_eq!(ask("bytes=-4"), Some((RangeAsk::Suffix, Some((6, 9)))));
        assert_eq!(
            ask("bytes=-40"),
            Some((RangeAsk::SuffixPastStart, Some((0, 9))))
        );
        assert_eq!(ask("bytes=10-"), Some((RangeAsk::Unsatisfiable, None)));
        assert_eq!(ask("bytes=-0"), Some((RangeAsk::Unsatisfiable, None)));
        for none in [
            "bytes=9-0",
            "bytes=abc",
            "bytes=0-1,3-4",
            "items=0-1",
            "bytes=-",
            "bytes",
        ] {
            assert_eq!(ask(none), None, "{none}");
        }
        assert_eq!(
            byte_range(b"bytes=0-", "bytes", 0),
            Some((RangeAsk::Unsatisfiable, None))
        );
    }

    proptest! {
        #[test]
        fn any_value_names_bytes_of_the_body_or_none(
            value in proptest::collection::vec(any::<u8>(), 0..300),
            digits in "bytes=[0-9]{0,30}-[0-9]{0,30}",
            length in any::<u64>(),
        ) {
            for v in [value.as_slice(), digits.as_bytes()] {
                if let Some((_, Some((first, last)))) = byte_range(v, "bytes", length) {
                    prop_assert!(first <= last && last < length);
                }
            }
        }
    }
}
