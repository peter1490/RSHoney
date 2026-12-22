//! Sorted sets and streams: the types kept beside [`crate::keyspace::Data`], with the Redis
//! number formats they are answered in.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use bytes::Bytes;

/// A finite or infinite score (never NaN), ordered as numbers: `-0` equals `0`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Score(f64);

impl Score {
    /// `None` for NaN.
    pub(crate) fn new(v: f64) -> Option<Self> {
        (!v.is_nan()).then_some(Self(v))
    }

    pub(crate) fn get(self) -> f64 {
        self.0
    }
}

impl PartialEq for Score {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Score {}

impl Ord for Score {
    fn cmp(&self, other: &Self) -> Ordering {
        // No NaN inside: the comparison is total.
        self.0.partial_cmp(&other.0).unwrap_or(Ordering::Equal)
    }
}

impl PartialOrd for Score {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Members ordered by score, then by bytes.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct ZSet {
    scores: HashMap<Bytes, Score>,
    order: BTreeSet<(Score, Bytes)>,
}

impl ZSet {
    pub(crate) fn len(&self) -> usize {
        self.scores.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.scores.is_empty()
    }

    pub(crate) fn score(&self, member: &[u8]) -> Option<f64> {
        self.scores.get(member).map(|s| s.get())
    }

    /// Sets the score of `member`; true when the member is new.
    pub(crate) fn insert(&mut self, member: Bytes, score: Score) -> bool {
        match self.scores.insert(member.clone(), score) {
            Some(old) => {
                self.order.remove(&(old, member.clone()));
                self.order.insert((score, member));
                false
            }
            None => {
                self.order.insert((score, member));
                true
            }
        }
    }

    pub(crate) fn remove(&mut self, member: &[u8]) -> Option<f64> {
        let (k, old) = self.scores.remove_entry(member)?;
        self.order.remove(&(old, k));
        Some(old.get())
    }

    /// Members in order.
    pub(crate) fn iter(&self) -> impl DoubleEndedIterator<Item = (&Bytes, f64)> {
        self.order.iter().map(|(s, m)| (m, s.get()))
    }

    /// Position of `member` counted from the lowest score.
    pub(crate) fn rank(&self, member: &[u8]) -> Option<usize> {
        self.scores.get(member)?;
        self.iter().position(|(m, _)| m == member)
    }

    pub(crate) fn pop(&mut self, max: bool) -> Option<(Bytes, f64)> {
        let (s, m) = if max {
            self.order.pop_last()?
        } else {
            self.order.pop_first()?
        };
        self.scores.remove(&m);
        Some((m, s.get()))
    }

    /// Longest member, in bytes.
    pub(crate) fn longest(&self) -> usize {
        self.scores.keys().map(Bytes::len).max().unwrap_or(0)
    }

    pub(crate) fn size(&self) -> usize {
        self.scores.keys().map(|m| m.len() + 16).sum()
    }
}

/// A stream entry identifier, `ms-seq`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct StreamId {
    /// Milliseconds.
    pub ms: u64,
    /// Sequence within the millisecond.
    pub seq: u64,
}

impl StreamId {
    pub(crate) const MIN: Self = Self { ms: 0, seq: 0 };
    pub(crate) const MAX: Self = Self {
        ms: u64::MAX,
        seq: u64::MAX,
    };

    /// The next identifier, `None` after the last possible one.
    pub(crate) fn next(self) -> Option<Self> {
        match self.seq.checked_add(1) {
            Some(seq) => Some(Self { ms: self.ms, seq }),
            None => self.ms.checked_add(1).map(|ms| Self { ms, seq: 0 }),
        }
    }

    /// The previous identifier, `None` before `0-0`.
    pub(crate) fn prev(self) -> Option<Self> {
        match self.seq.checked_sub(1) {
            Some(seq) => Some(Self { ms: self.ms, seq }),
            None => self.ms.checked_sub(1).map(|ms| Self { ms, seq: u64::MAX }),
        }
    }

    pub(crate) fn text(self) -> String {
        format!("{}-{}", self.ms, self.seq)
    }

    /// `ms` or `ms-seq`, canonical digits only; `missing` is the sequence of a bare `ms`.
    pub(crate) fn parse(s: &[u8], missing: u64) -> Option<Self> {
        let t = std::str::from_utf8(s).ok()?;
        match t.split_once('-') {
            Some((ms, seq)) => Some(Self {
                ms: parse_u64(ms)?,
                seq: parse_u64(seq)?,
            }),
            None => Some(Self {
                ms: parse_u64(t)?,
                seq: missing,
            }),
        }
    }
}

/// Unsigned decimal digits, at most `u64::MAX`.
pub(crate) fn parse_u64(t: &str) -> Option<u64> {
    if t.is_empty() || t.len() > 20 || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    t.parse().ok()
}

/// Entries of a stream and what it remembers about them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Stream {
    pub(crate) entries: BTreeMap<StreamId, Vec<(Bytes, Bytes)>>,
    pub(crate) last_id: StreamId,
    pub(crate) entries_added: u64,
    pub(crate) max_deleted: StreamId,
    /// Consumer groups created: name and last delivered identifier.
    pub(crate) groups: Vec<(Bytes, StreamId)>,
}

/// Bytes counted for one stream entry.
pub(crate) fn entry_bytes(fields: &[(Bytes, Bytes)]) -> usize {
    fields
        .iter()
        .map(|(f, v)| f.len() + v.len() + 16)
        .sum::<usize>()
        + 24
}

impl Stream {
    /// Entries held.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn size(&self) -> usize {
        self.entries.values().map(|f| entry_bytes(f)).sum::<usize>()
            + self.groups.iter().map(|(n, _)| n.len() + 24).sum::<usize>()
    }

    /// Removes `id`, remembering the largest removed identifier.
    pub(crate) fn remove(&mut self, id: StreamId) -> Option<usize> {
        let f = self.entries.remove(&id)?;
        self.max_deleted = self.max_deleted.max(id);
        Some(entry_bytes(&f))
    }
}

/// A score as Redis writes it (`addReplyDouble`): integers within ±2^62 as integers, else the
/// shortest digits laid out as `fpconv_dtoa` does.
pub(crate) fn format_score(v: f64) -> String {
    if v.is_nan() {
        return "nan".into();
    }
    if v.is_infinite() {
        return if v < 0.0 { "-inf" } else { "inf" }.into();
    }
    const LIMIT: f64 = 4_611_686_018_427_387_904.0; // 2^62
    if v.fract() == 0.0 && (-LIMIT..=LIMIT).contains(&v) {
        return format!("{}", v as i64);
    }
    // Shortest round-trip digits and their decimal exponent.
    let e = format!("{:e}", v.abs());
    let Some((mantissa, exp)) = e.split_once('e') else {
        return e;
    };
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let exp: i64 = exp.parse().unwrap_or(0);
    let n = i64::try_from(digits.len()).unwrap_or(1);
    // Exponent of the last digit.
    let k = exp.saturating_sub(n - 1);
    let sci = exp.unsigned_abs();
    let mut out = String::new();
    if v.is_sign_negative() {
        out.push('-');
    }
    if k >= 0 && sci < u64::try_from(n + 7).unwrap_or(0) {
        out.push_str(&digits);
        out.extend(std::iter::repeat_n('0', usize::try_from(k).unwrap_or(0)));
    } else if k < 0 && (k > -7 || sci < 4) {
        let point = n + k;
        if point <= 0 {
            out.push_str("0.");
            out.extend(std::iter::repeat_n(
                '0',
                usize::try_from(-point).unwrap_or(0),
            ));
            out.push_str(&digits);
        } else {
            let at = usize::try_from(point).unwrap_or(0).min(digits.len());
            out.push_str(digits.get(..at).unwrap_or(""));
            out.push('.');
            out.push_str(digits.get(at..).unwrap_or(""));
        }
    } else {
        let mut chars = digits.chars();
        if let Some(first) = chars.next() {
            out.push(first);
        }
        let rest: String = chars.collect();
        if !rest.is_empty() {
            out.push('.');
            out.push_str(&rest);
        }
        out.push('e');
        out.push(if exp < 0 { '-' } else { '+' });
        out.push_str(&sci.to_string());
    }
    out
}

/// A score argument as `strtod` reads it in Redis: the whole argument, no surrounding blanks,
/// `inf`/`infinity` in any case, hexadecimal integers; never NaN.
pub(crate) fn parse_score(s: &[u8]) -> Option<f64> {
    if s.is_empty() || s.len() > 5 * 1024 {
        return None;
    }
    let t = std::str::from_utf8(s).ok()?;
    let (neg, body) = match t.as_bytes().first() {
        Some(b'-') => (true, t.get(1..)?),
        Some(b'+') => (false, t.get(1..)?),
        _ => (false, t),
    };
    let v = if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        hex.bytes().fold(0.0f64, |a, b| {
            a * 16.0 + f64::from(char::from(b).to_digit(16).unwrap_or(0))
        })
    } else if body.eq_ignore_ascii_case("inf") || body.eq_ignore_ascii_case("infinity") {
        f64::INFINITY
    } else {
        // Digits, one point and an exponent; no sign here (taken above), no names.
        if !body
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
            || body.starts_with(['+', '-', 'e', 'E'])
        {
            return None;
        }
        body.parse::<f64>().ok()?
    };
    let v = if neg { -v } else { v };
    (!v.is_nan()).then_some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_print_as_the_reference_does() {
        // Pairs captured from redis 8.12.2 (tests/fixtures/captured-redis-8.12.2/s6).
        for (input, want) in [
            ("1e-7", "1e-7"),
            ("1.5e-7", "1.5e-7"),
            ("0.000001", "0.000001"),
            ("0.0000012", "1.2e-6"),
            ("1.5e17", "150000000000000000"),
            ("1e19", "1e+19"),
            ("-1e22", "-1e+22"),
            ("123456.789", "123456.789"),
            ("7.5", "7.5"),
            ("-0", "0"),
        ] {
            let v = parse_score(input.as_bytes()).expect(input);
            assert_eq!(format_score(v), want, "{input}");
        }
        assert_eq!(format_score(f64::INFINITY), "inf");
        assert_eq!(parse_score(b"0x10"), Some(16.0));
        for bad in [&b" 1"[..], b"1 ", b"1_000", b"nan", b"", b"--1", b"+-1"] {
            assert_eq!(parse_score(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn zset_order_and_ranks() {
        let mut z = ZSet::default();
        for (m, s) in [("b", 2.0), ("a", 2.0), ("c", -0.0), ("d", 0.0)] {
            assert!(z.insert(Bytes::from(m), Score::new(s).expect("score")));
        }
        assert!(!z.insert(Bytes::from("b"), Score::new(1.0).expect("score")));
        let order: Vec<&[u8]> = z.iter().map(|(m, _)| &m[..]).collect();
        assert_eq!(order, [b"c", b"d", b"b", b"a"]);
        assert_eq!(z.rank(b"b"), Some(2));
        assert_eq!(z.pop(true).map(|(m, _)| m), Some(Bytes::from("a")));
        assert_eq!(z.remove(b"c"), Some(0.0));
        assert_eq!(z.len(), 2);
    }

    #[test]
    fn stream_ids_parse_and_step() {
        assert_eq!(StreamId::parse(b"5", 7), Some(StreamId { ms: 5, seq: 7 }));
        assert_eq!(StreamId::parse(b"5-1", 0), Some(StreamId { ms: 5, seq: 1 }));
        for bad in [
            &b"-1"[..],
            b"5-",
            b"a",
            b"1-2-3",
            b"",
            b"18446744073709551616",
        ] {
            assert_eq!(StreamId::parse(bad, 0), None, "{bad:?}");
        }
        assert_eq!(StreamId::MAX.next(), None);
        assert_eq!(StreamId::MIN.prev(), None);
        assert_eq!(
            StreamId {
                ms: 1,
                seq: u64::MAX
            }
            .next(),
            Some(StreamId { ms: 2, seq: 0 })
        );
    }
}
