//! Calendar recurrence for maintenance windows ("first Sunday of the month, 02:00 for 3h").
//!
//! A [`CalendarSpec`] selects days (months, days of the month, weekdays, n-th weekday of the
//! month) and gives a local start time, a duration and a fixed UTC offset. There is no time
//! zone database: daylight-saving changes are the operator's business (declare two windows,
//! or use the UTC offset in force). Every computation is bounded: an occurrence lasts at
//! most [`MAX_OCCURRENCE`], so deciding whether an instant is covered looks at no more than
//! eight candidate days.

use serde::{Deserialize, Serialize};
use time::{Date, Month, Weekday};

use crate::error::LoadIssue;
use crate::time::{Millis, Timestamp};

/// Longest occurrence accepted.
pub const MAX_OCCURRENCE: Millis = Millis::days(7);
/// Most entries per selector list.
pub const MAX_SELECTOR_ENTRIES: usize = 31;

const DAY_MS: i64 = 86_400_000;
/// Julian day number of 1970-01-01.
const UNIX_EPOCH_JULIAN_DAY: i64 = 2_440_588;

/// A day of the week.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DayOfWeek {
    /// Monday.
    #[serde(alias = "mon")]
    Monday,
    /// Tuesday.
    #[serde(alias = "tue")]
    Tuesday,
    /// Wednesday.
    #[serde(alias = "wed")]
    Wednesday,
    /// Thursday.
    #[serde(alias = "thu")]
    Thursday,
    /// Friday.
    #[serde(alias = "fri")]
    Friday,
    /// Saturday.
    #[serde(alias = "sat")]
    Saturday,
    /// Sunday.
    #[serde(alias = "sun")]
    Sunday,
}

impl DayOfWeek {
    fn of(w: Weekday) -> Self {
        match w {
            Weekday::Monday => DayOfWeek::Monday,
            Weekday::Tuesday => DayOfWeek::Tuesday,
            Weekday::Wednesday => DayOfWeek::Wednesday,
            Weekday::Thursday => DayOfWeek::Thursday,
            Weekday::Friday => DayOfWeek::Friday,
            Weekday::Saturday => DayOfWeek::Saturday,
            Weekday::Sunday => DayOfWeek::Sunday,
        }
    }
}

/// Calendar recurrence of a maintenance window. Every selector that is given must match
/// (empty selectors match every day):
///
/// ```yaml
/// calendar:
///   weekdays: [sunday]
///   nth: [1]              # first Sunday of the month (-1: last)
///   at: "02:00"           # local start time
///   duration: 3h
///   utc_offset: "+01:00"  # optional, default UTC
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalendarSpec {
    /// Months, 1 to 12.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub months: Vec<u8>,
    /// Days of the month: 1 to 31, or -1 to -31 counted from the end (-1: last day). A day
    /// that does not exist in a month (31 in April) never matches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub days: Vec<i8>,
    /// Days of the week.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub weekdays: Vec<DayOfWeek>,
    /// Which occurrence of the weekday in the month: 1 to 5, or -1 to -5 from the end.
    /// Requires `weekdays`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nth: Vec<i8>,
    /// Local start time, `HH:MM` or `HH:MM:SS`.
    pub at: String,
    /// Length of each occurrence (1m to 7d).
    pub duration: Millis,
    /// Fixed offset of local time from UTC, `+HH:MM` or `-HH:MM` (default `+00:00`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utc_offset: Option<String>,
}

/// Parses `HH:MM[:SS]` into milliseconds since midnight.
fn parse_time_of_day(s: &str) -> Option<i64> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() < 2 || parts.len() > 3 || s.len() > 8 {
        return None;
    }
    let num = |p: &str, max: i64| -> Option<i64> {
        if p.len() != 2 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse::<i64>().ok().filter(|v| *v <= max)
    };
    let h = num(parts.first()?, 23)?;
    let m = num(parts.get(1)?, 59)?;
    let sec = match parts.get(2) {
        Some(p) => num(p, 59)?,
        None => 0,
    };
    Some(((h * 60 + m) * 60 + sec) * 1_000)
}

/// Parses `±HH:MM` into milliseconds (at most ±18h).
fn parse_offset(s: &str) -> Option<i64> {
    let (sign, rest) = match s.as_bytes().first()? {
        b'+' => (1, s.get(1..)?),
        b'-' => (-1, s.get(1..)?),
        _ => return None,
    };
    let (h, m) = rest.split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let h: i64 = h.parse().ok().filter(|v: &i64| (0..=18).contains(v))?;
    let m: i64 = m.parse().ok().filter(|v: &i64| (0..=59).contains(v))?;
    let total = (h * 60 + m) * 60_000;
    (total <= 18 * 3_600_000).then_some(sign * total)
}

fn days_in_month(year: i32, month: Month) -> i64 {
    match month {
        Month::January
        | Month::March
        | Month::May
        | Month::July
        | Month::August
        | Month::October
        | Month::December => 31,
        Month::April | Month::June | Month::September | Month::November => 30,
        Month::February => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap { 29 } else { 28 }
        }
    }
}

fn date_of_day(day: i64) -> Option<Date> {
    let jd = i32::try_from(day.checked_add(UNIX_EPOCH_JULIAN_DAY)?).ok()?;
    Date::from_julian_day(jd).ok()
}

impl CalendarSpec {
    /// Checks every field; `loc` prefixes the issue location.
    pub(crate) fn validate(&self, loc: &str) -> Result<(), LoadIssue> {
        if parse_time_of_day(&self.at).is_none() {
            return Err(LoadIssue::new(
                format!("{loc}.at"),
                "expected a local time HH:MM or HH:MM:SS",
            ));
        }
        if self.duration.0 < 60_000 || self.duration > MAX_OCCURRENCE {
            return Err(LoadIssue::new(
                format!("{loc}.duration"),
                "must be between 1m and 7d",
            ));
        }
        if let Some(o) = &self.utc_offset
            && parse_offset(o).is_none()
        {
            return Err(LoadIssue::new(
                format!("{loc}.utc_offset"),
                "expected +HH:MM or -HH:MM, at most 18 hours",
            ));
        }
        let too_many = |n: usize, k: &str| {
            if n > MAX_SELECTOR_ENTRIES {
                Err(LoadIssue::new(
                    format!("{loc}.{k}"),
                    format!("more than {MAX_SELECTOR_ENTRIES} entries"),
                ))
            } else {
                Ok(())
            }
        };
        too_many(self.months.len(), "months")?;
        too_many(self.days.len(), "days")?;
        too_many(self.weekdays.len(), "weekdays")?;
        too_many(self.nth.len(), "nth")?;
        if self.months.iter().any(|m| !(1..=12).contains(m)) {
            return Err(LoadIssue::new(
                format!("{loc}.months"),
                "months are 1 to 12",
            ));
        }
        if self.days.iter().any(|d| *d == 0 || !(-31..=31).contains(d)) {
            return Err(LoadIssue::new(
                format!("{loc}.days"),
                "days are 1 to 31 or -1 to -31",
            ));
        }
        if self.nth.iter().any(|n| *n == 0 || !(-5..=5).contains(n)) {
            return Err(LoadIssue::new(
                format!("{loc}.nth"),
                "nth is 1 to 5 or -1 to -5",
            ));
        }
        if !self.nth.is_empty() && self.weekdays.is_empty() {
            return Err(LoadIssue::new(
                format!("{loc}.nth"),
                "nth needs weekdays (for example weekdays: [sunday], nth: [1])",
            ));
        }
        Ok(())
    }

    /// True when the calendar selects `date`.
    pub fn matches_date(&self, date: Date) -> bool {
        let month = date.month();
        let day = i64::from(date.day());
        let dim = days_in_month(date.year(), month);
        if !self.months.is_empty() && !self.months.contains(&u8::from(month)) {
            return false;
        }
        if !self.days.is_empty()
            && !self.days.iter().any(|d| {
                let d = i64::from(*d);
                if d > 0 { day == d } else { day == dim + 1 + d }
            })
        {
            return false;
        }
        if !self.weekdays.is_empty() && !self.weekdays.contains(&DayOfWeek::of(date.weekday())) {
            return false;
        }
        if !self.nth.is_empty()
            && !self.nth.iter().any(|n| {
                let n = i64::from(*n);
                if n > 0 {
                    (day - 1) / 7 + 1 == n
                } else {
                    (dim - day) / 7 + 1 == -n
                }
            })
        {
            return false;
        }
        true
    }

    fn offset_ms(&self) -> i64 {
        self.utc_offset
            .as_deref()
            .and_then(parse_offset)
            .unwrap_or(0)
    }

    /// The occurrence covering `now`, as `(start, end)`, considering only occurrences that
    /// start in `[from, until)`.
    pub fn occurrence_at(
        &self,
        now: Timestamp,
        from: Timestamp,
        until: Timestamp,
    ) -> Option<(Timestamp, Timestamp)> {
        let at = parse_time_of_day(&self.at)?;
        let len = self.duration.0.clamp(0, MAX_OCCURRENCE.0);
        if len == 0 {
            return None;
        }
        let off = self.offset_ms();
        let local_now = now.0.checked_add(off)?;
        let first_day = local_now
            .checked_sub(len)?
            .checked_sub(at)?
            .div_euclid(DAY_MS);
        let last_day = local_now.checked_sub(at)?.div_euclid(DAY_MS);
        let mut d = first_day;
        while d <= last_day {
            if let Some(date) = date_of_day(d)
                && self.matches_date(date)
            {
                let start = d
                    .checked_mul(DAY_MS)
                    .and_then(|v| v.checked_add(at))
                    .and_then(|v| v.checked_sub(off));
                if let Some(start) = start
                    && start >= from.0
                    && start < until.0
                    && start <= now.0
                    && now.0 < start.saturating_add(len)
                {
                    return Some((Timestamp(start), Timestamp(start.saturating_add(len))));
                }
            }
            d = d.saturating_add(1);
        }
        None
    }

    /// The first occurrence starting at or after `after` and before `until`, searching at
    /// most `max_days` days ahead.
    pub fn next_occurrence(
        &self,
        after: Timestamp,
        until: Timestamp,
        max_days: u32,
    ) -> Option<(Timestamp, Timestamp)> {
        let at = parse_time_of_day(&self.at)?;
        let len = self.duration.0.clamp(0, MAX_OCCURRENCE.0);
        let off = self.offset_ms();
        let local = after.0.checked_add(off)?;
        let mut d = local.checked_sub(at)?.div_euclid(DAY_MS);
        for _ in 0..=max_days {
            if let Some(date) = date_of_day(d)
                && self.matches_date(date)
                && let Some(start) = d
                    .checked_mul(DAY_MS)
                    .and_then(|v| v.checked_add(at))
                    .and_then(|v| v.checked_sub(off))
                && start >= after.0
            {
                if start >= until.0 {
                    return None;
                }
                return Some((Timestamp(start), Timestamp(start.saturating_add(len))));
            }
            d = d.checked_add(1)?;
        }
        None
    }
}
