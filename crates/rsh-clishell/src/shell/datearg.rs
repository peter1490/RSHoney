//! The date strings `date -d` and `touch -d` take: `@seconds`, calendar dates and times with
//! an optional zone, and the relative forms (`yesterday`, `2 days ago`, `next week`).
//!
//! Input is an argument typed by the attacker: its length and the number of words are
//! bounded, and all arithmetic saturates.

use crate::timefmt::civil_from_unix;

/// Longest string read.
const MAX_LEN: usize = 256;
/// Most words read.
const MAX_WORDS: usize = 32;

/// Which forms a tool reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Forms {
    /// `yesterday`, `next week`, `3 days ago` and the like (GNU; BusyBox has none).
    pub relative: bool,
}

/// Days from the epoch of a proleptic Gregorian date; `day` may run past the month's end.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    // Howard Hinnant's algorithm, with months folded into the year first.
    let year = year.saturating_add((month - 1).div_euclid(12));
    let month = (month - 1).rem_euclid(12) + 1;
    let y = if month <= 2 {
        year.saturating_sub(1)
    } else {
        year
    };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.saturating_mul(146_097)
        .saturating_add(doe - 719_468)
        .saturating_add(day.saturating_sub(1))
}

fn number(s: &str, max_digits: usize) -> Option<i64> {
    if s.is_empty() || s.len() > max_digits || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn month_name(word: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
    ];
    if word.len() < 3 {
        return None;
    }
    MONTHS
        .iter()
        .position(|m| *m == word || m.get(..3) == Some(word))
        .map(|i| i as i64 + 1)
}

/// 0 is Sunday.
fn weekday_name(word: &str) -> Option<i64> {
    const DAYS: [&str; 7] = [
        "sunday",
        "monday",
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
        "saturday",
    ];
    if word.len() < 3 {
        return None;
    }
    DAYS.iter()
        .position(|d| *d == word || d.get(..3) == Some(word))
        .map(|i| i as i64)
}

/// A relative unit: (months, seconds) of one of it.
fn unit(word: &str) -> Option<(i64, i64)> {
    let word = word.strip_suffix('s').unwrap_or(word);
    Some(match word {
        "sec" | "second" => (0, 1),
        "min" | "minute" => (0, 60),
        "hour" => (0, 3600),
        "day" => (0, 86_400),
        "week" => (0, 7 * 86_400),
        "fortnight" => (0, 14 * 86_400),
        "month" => (1, 0),
        "year" => (12, 0),
        _ => return None,
    })
}

/// `+HHMM`, `-HH:MM`, `Z`, `UTC`, `GMT` as seconds east of Greenwich.
fn zone(word: &str) -> Option<i64> {
    if matches!(word, "z" | "utc" | "gmt" | "ut") {
        return Some(0);
    }
    let sign = match word.bytes().next()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let rest: String = word.get(1..)?.chars().filter(|c| *c != ':').collect();
    let (h, m) = match rest.len() {
        1 | 2 => (number(&rest, 2)?, 0),
        3 | 4 => {
            let at = rest.len() - 2;
            (number(rest.get(..at)?, 2)?, number(rest.get(at..)?, 2)?)
        }
        _ => return None,
    };
    (h <= 24 && m < 60).then_some(sign * (h * 3600 + m * 60))
}

/// `HH:MM[:SS[.fraction]]`.
fn clock(word: &str) -> Option<(i64, i64, i64)> {
    let mut parts = word.split(':');
    let h = number(parts.next()?, 2)?;
    let m = number(parts.next()?, 2)?;
    let s = match parts.next() {
        Some(s) => number(s.split(['.', ',']).next()?, 2)?,
        None => 0,
    };
    (parts.next().is_none() && h < 24 && m < 60 && s < 62).then_some((h, m, s))
}

/// `YYYY-MM-DD`, `YYYY/MM/DD`, `YYYYMMDD`, `MM/DD/YYYY`.
fn calendar(word: &str) -> Option<(i64, i64, i64)> {
    let ok = |y: i64, m: i64, d: i64| {
        let last = match m {
            2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        ((1..=12).contains(&m) && (1..=last).contains(&d)).then_some((y, m, d))
    };
    let parts: Vec<&str> = word.split(['-', '/']).take(4).collect();
    match parts.as_slice() {
        [a, b, c] if a.len() == 4 => ok(number(a, 4)?, number(b, 2)?, number(c, 2)?),
        [a, b, c] if c.len() == 4 && word.contains('/') => {
            ok(number(c, 4)?, number(a, 2)?, number(b, 2)?)
        }
        [a] if a.len() == 8 => ok(
            number(a.get(..4)?, 4)?,
            number(a.get(4..6)?, 2)?,
            number(a.get(6..)?, 2)?,
        ),
        _ => None,
    }
}

#[derive(Default)]
struct Parts {
    date: Option<(i64, i64, i64)>,
    time: Option<(i64, i64, i64)>,
    zone: Option<i64>,
    weekday: Option<(i64, i64)>,
    months: i64,
    seconds: i64,
    relative: bool,
    now_word: bool,
}

/// The instant `text` names, in seconds since the epoch. `now` is the current instant and
/// `offset` the local zone, seconds east of Greenwich. `None` for a string the tool
/// rejects.
pub(super) fn parse(text: &str, now: i64, offset: i64, forms: Forms) -> Option<i64> {
    if text.len() > MAX_LEN {
        return None;
    }
    let text = text.trim().to_ascii_lowercase();
    if let Some(at) = text.strip_prefix('@') {
        let (sign, digits) = match at.strip_prefix('-') {
            Some(d) => (-1, d),
            None => (1, at),
        };
        let whole = digits.split('.').next()?;
        return number(whole, 17).map(|n| sign * n);
    }
    let words: Vec<&str> = text
        .split([' ', '\t', ','])
        .filter(|w| !w.is_empty())
        .take(MAX_WORDS + 1)
        .collect();
    if words.len() > MAX_WORDS {
        return None;
    }
    let today = civil_from_unix(now.saturating_add(offset));
    let mut p = Parts::default();
    let mut i = 0;
    while let Some(word) = words.get(i).copied() {
        i += 1;
        // `2024-01-01T12:00:00Z`
        if let Some((d, rest)) = word.split_once('t')
            && let Some(date) = calendar(d)
        {
            let at = rest.find(['z', '+', '-']).unwrap_or(rest.len());
            p.date = Some(date);
            p.time = Some(clock(rest.get(..at)?)?);
            let z = rest.get(at..)?;
            if !z.is_empty() {
                p.zone = Some(zone(z)?);
            }
        } else if let Some(date) = calendar(word) {
            p.date = Some(date);
        } else if let Some((mut h, m, s)) = clock(word) {
            if let Some(half @ ("am" | "pm")) = words.get(i).copied() {
                if h == 0 || h > 12 {
                    return None;
                }
                h = h % 12 + if half == "pm" { 12 } else { 0 };
                i += 1;
            }
            p.time = Some((h, m, s));
        } else if let Some(z) = zone(word).filter(|_| p.time.is_some() || !forms.relative) {
            p.zone = Some(z);
        } else if matches!(word, "utc" | "gmt") {
            p.zone = Some(0);
        } else if let Some(month) = month_name(word) {
            // `Dec 24 [2026]`
            let day = number(words.get(i)?, 2)?;
            i += 1;
            let mut year = today.year;
            if let Some(y) = words
                .get(i)
                .filter(|w| w.len() == 4)
                .and_then(|w| number(w, 4))
            {
                year = y;
                i += 1;
            }
            if !(1..=31).contains(&day) {
                return None;
            }
            p.date = Some((year, month, day));
        } else if let Some(month) = words
            .get(i)
            .and_then(|w| month_name(w))
            .filter(|_| number(word, 2).is_some())
        {
            // `24 Dec [2026]`
            let day = number(word, 2)?;
            i += 1;
            let mut year = today.year;
            if let Some(y) = words
                .get(i)
                .filter(|w| w.len() == 4)
                .and_then(|w| number(w, 4))
            {
                year = y;
                i += 1;
            }
            if !(1..=31).contains(&day) {
                return None;
            }
            p.date = Some((year, month, day));
        } else if let Some(y) = number(word, 4).filter(|_| word.len() == 4 && p.date.is_some()) {
            // The year after the time, as `date` itself prints it.
            if let Some(date) = p.date.as_mut() {
                date.0 = y;
            }
        } else if let Some(day) = weekday_name(word) {
            p.weekday = Some((day, 0));
        } else if !forms.relative {
            return None;
        } else {
            match word {
                "now" | "today" => p.now_word = true,
                "yesterday" => {
                    p.seconds = p.seconds.saturating_sub(86_400);
                    p.relative = true;
                }
                "tomorrow" => {
                    p.seconds = p.seconds.saturating_add(86_400);
                    p.relative = true;
                }
                "ago" => {
                    p.months = p.months.saturating_neg();
                    p.seconds = p.seconds.saturating_neg();
                }
                "next" | "last" | "this" => {
                    let n = match word {
                        "next" => 1,
                        "last" => -1,
                        _ => 0,
                    };
                    let what = words.get(i).copied()?;
                    i += 1;
                    if let Some(day) = weekday_name(what) {
                        p.weekday = Some((day, n));
                    } else {
                        let (months, seconds) = unit(what)?;
                        p.months = p.months.saturating_add(n * months);
                        p.seconds = p.seconds.saturating_add(n * seconds);
                        p.relative = true;
                    }
                }
                _ => {
                    // `+3 days`, `-1week`, `2 hours`, or a unit alone (`month ago`).
                    let (sign, rest) = match word.as_bytes().first() {
                        Some(b'+') => (1, word.get(1..)?),
                        Some(b'-') => (-1, word.get(1..)?),
                        _ => (1, word),
                    };
                    let at = rest
                        .find(|c: char| !c.is_ascii_digit())
                        .unwrap_or(rest.len());
                    let (digits, mut what) = (rest.get(..at)?, rest.get(at..)?);
                    let n = match digits {
                        "" if word == rest => 1,
                        d => number(d, 12)?,
                    };
                    if what.is_empty() {
                        what = words.get(i).copied()?;
                        i += 1;
                    }
                    let (months, seconds) = unit(what)?;
                    p.months = p.months.saturating_add((sign * n).saturating_mul(months));
                    p.seconds = p.seconds.saturating_add((sign * n).saturating_mul(seconds));
                    p.relative = true;
                }
            }
        }
    }

    let zone = p.zone.unwrap_or(offset);
    let local = civil_from_unix(now.saturating_add(zone));
    let (mut year, mut month, mut day) =
        p.date
            .unwrap_or((local.year, i64::from(local.month), i64::from(local.day)));
    let (h, m, s) = match p.time {
        Some(t) => t,
        // A string that only moves from now keeps the time of day; a date or nothing at
        // all means midnight.
        None if p.date.is_none() && p.weekday.is_none() && (p.relative || p.now_word) => (
            i64::from(local.hour),
            i64::from(local.minute),
            i64::from(local.second),
        ),
        None => (0, 0, 0),
    };
    month = month.saturating_add(p.months);
    year = year.saturating_add((month - 1).div_euclid(12));
    month = (month - 1).rem_euclid(12) + 1;
    if year.unsigned_abs() > 1_000_000 {
        return None;
    }
    if let Some((want, direction)) = p.weekday
        && p.date.is_none()
    {
        let have = i64::from(local.weekday);
        let mut ahead = (want - have).rem_euclid(7);
        ahead = match direction {
            1 if ahead == 0 => 7,
            -1 => ahead - 7,
            _ => ahead,
        };
        day = day.saturating_add(ahead);
    }
    let t = days_from_civil(year, month, day)
        .saturating_mul(86_400)
        .saturating_add(h * 3600 + m * 60 + s)
        .saturating_sub(zone)
        .saturating_add(p.seconds);
    Some(t)
}

/// `[[CC]YY]MMDDhhmm[.ss]`, the stamp of `touch -t`.
pub(super) fn stamp(text: &str, now: i64, offset: i64) -> Option<i64> {
    if text.len() > 16 {
        return None;
    }
    let (main, seconds) = match text.split_once('.') {
        Some((m, s)) if s.len() == 2 => (m, number(s, 2)?),
        Some(_) => return None,
        None => (text, 0),
    };
    let current = civil_from_unix(now.saturating_add(offset)).year;
    let (year, rest) = match main.len() {
        8 => (current, main),
        10 => {
            let yy = number(main.get(..2)?, 2)?;
            (if yy < 69 { 2000 + yy } else { 1900 + yy }, main.get(2..)?)
        }
        12 => (number(main.get(..4)?, 4)?, main.get(4..)?),
        _ => return None,
    };
    let field = |at: usize| rest.get(at..at + 2).and_then(|f| number(f, 2));
    let (month, day, h, m) = (field(0)?, field(2)?, field(4)?, field(6)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || h > 23 || m > 59 || seconds > 61 {
        return None;
    }
    Some(
        days_from_civil(year, month, day)
            .saturating_mul(86_400)
            .saturating_add(h * 3600 + m * 60 + seconds)
            .saturating_sub(offset),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const GNU: Forms = Forms { relative: true };
    /// 2026-12-24 02:38:54 UTC, a Thursday.
    const NOW: i64 = 1_798_079_934;

    #[test]
    fn calendar_and_relative_strings() {
        let at = |s: &str| parse(s, NOW, 0, GNU);
        assert_eq!(at("@0"), Some(0));
        assert_eq!(at("2024-01-01 12:00:00"), Some(1_704_110_400));
        assert_eq!(at("2024-01-01T12:00:00Z"), Some(1_704_110_400));
        assert_eq!(at("2024-01-01 13:00 +0100"), Some(1_704_110_400));
        assert_eq!(at("2020-01-01 00:00"), Some(1_577_836_800));
        assert_eq!(at("now"), Some(NOW));
        assert_eq!(at("yesterday"), Some(NOW - 86_400));
        assert_eq!(at("1 day ago"), Some(NOW - 86_400));
        assert_eq!(at("+2 hours"), Some(NOW + 7200));
        assert_eq!(at("next week"), Some(NOW + 7 * 86_400));
        assert_eq!(at("Thu Dec 24 02:38:54 UTC 2026"), Some(NOW));
        assert_eq!(at("24 Dec 2026"), Some(NOW - 9534));
        assert_eq!(at("2026-01-31 +1 month"), at("2026-03-03"));
        assert_eq!(at("next monday"), at("2026-12-28"));
        assert_eq!(at("last friday"), at("2026-12-18"));
        assert_eq!(at("no such day"), None);
        assert_eq!(at("2024-02-30"), None);
        assert_eq!(parse("yesterday", NOW, 0, Forms { relative: false }), None);
    }

    #[test]
    fn stamps() {
        assert_eq!(stamp("202001010000", NOW, 0), Some(1_577_836_800));
        assert_eq!(stamp("2001010000.30", NOW, 0), Some(1_577_836_830));
        assert_eq!(stamp("13010000", NOW, 0), None);
    }

    proptest! {
        #[test]
        fn arbitrary_strings_never_panic(s in ".{0,300}", now in any::<i64>(), off in any::<i32>()) {
            let off = i64::from(off % 86_400);
            let _ = parse(&s, now, off, GNU);
            let _ = stamp(&s, now, off);
        }

        #[test]
        fn date_like_strings_never_panic(
            s in "([0-9]{1,12}|next|last|ago|[+-]|days?|months?|years?|:|-|/| |t|z){0,24}",
            now in any::<i64>(),
        ) {
            let _ = parse(&s, now, 0, GNU);
            let _ = stamp(&s, now, 0);
        }
    }
}
