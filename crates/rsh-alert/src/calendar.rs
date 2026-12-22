//! Calendar recurrence for maintenance windows ("first Sunday of the month, 02:00 for 3h").
//!
//! A [`CalendarSpec`] selects days (months, days of the month, weekdays, n-th weekday of the
//! month) and gives a local start time, a duration and what "local" means: a named time zone
//! of the bundled IANA database, or a fixed UTC offset. Every computation is bounded: an
//! occurrence lasts at most [`MAX_OCCURRENCE`], so deciding whether an instant is covered
//! looks at no more than eleven candidate days.
//!
//! In a named zone the start follows the wall clock through daylight-saving changes, and the
//! duration is elapsed time. A start time the clocks skip (02:30 on the spring night in
//! Europe) happens the length of the gap later (03:30); a start time the clocks show twice
//! (02:30 in autumn) happens the first time (RFC 5545 reads local times the same way).

use std::sync::LazyLock;

use jiff::tz::{TimeZone, TimeZoneDatabase};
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
/// Longest time zone name accepted.
const MAX_ZONE_NAME: usize = 64;

/// The time zones compiled into the crate (none is read from the host).
static ZONES: LazyLock<TimeZoneDatabase> = LazyLock::new(TimeZoneDatabase::bundled);

/// Names the database answers with UTC although they mean that no zone is known.
const PLACEHOLDER_ZONES: [&str; 2] = ["Etc/Unknown", "Factory"];

fn zone(name: &str) -> Option<TimeZone> {
    if name.is_empty()
        || name.len() > MAX_ZONE_NAME
        || PLACEHOLDER_ZONES
            .iter()
            .any(|p| p.eq_ignore_ascii_case(name))
    {
        return None;
    }
    ZONES.get(name).ok()
}

/// What local time means for a calendar.
enum Clock {
    Offset(i64),
    Zone(TimeZone),
}

impl Clock {
    /// The local date at `instant`, as days since 1970-01-01.
    fn local_day(&self, instant: i64) -> Option<i64> {
        match self {
            Clock::Offset(offset) => Some(instant.checked_add(*offset)?.div_euclid(DAY_MS)),
            Clock::Zone(zone) => {
                let instant = jiff::Timestamp::from_millisecond(instant).ok()?;
                let local = zone.to_datetime(instant);
                let month = Month::try_from(u8::try_from(local.month()).ok()?).ok()?;
                let day = u8::try_from(local.day()).ok()?;
                let date = Date::from_calendar_date(i32::from(local.year()), month, day).ok()?;
                Some(i64::from(date.to_julian_day()) - UNIX_EPOCH_JULIAN_DAY)
            }
        }
    }

    /// The instant at which the local day `day` reaches `at` milliseconds past midnight.
    fn instant(&self, day: i64, at: i64) -> Option<i64> {
        match self {
            Clock::Offset(offset) => day
                .checked_mul(DAY_MS)?
                .checked_add(at)?
                .checked_sub(*offset),
            Clock::Zone(zone) => {
                let date = date_of_day(day)?;
                let part = |v: i64| i8::try_from(v).ok();
                let local = jiff::civil::Date::new(
                    i16::try_from(date.year()).ok()?,
                    part(i64::from(u8::from(date.month())))?,
                    part(i64::from(date.day()))?,
                )
                .ok()?
                .at(
                    part(at / 3_600_000)?,
                    part(at / 60_000 % 60)?,
                    part(at / 1_000 % 60)?,
                    0,
                );
                let instant = zone.to_ambiguous_timestamp(local).compatible().ok()?;
                Some(instant.as_millisecond())
            }
        }
    }
}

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
///   time_zone: Europe/Paris   # or utc_offset: "+01:00"; default UTC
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
    /// IANA name of the zone local time is read in (`Europe/Paris`); excludes
    /// `utc_offset`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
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
        if let Some(name) = &self.time_zone {
            if self.utc_offset.is_some() {
                return Err(LoadIssue::new(
                    format!("{loc}.time_zone"),
                    "give time_zone or utc_offset, not both",
                ));
            }
            if zone(name).is_none() {
                return Err(LoadIssue::new(
                    format!("{loc}.time_zone"),
                    "not a time zone of the IANA database (for example Europe/Paris)",
                ));
            }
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

    /// `None` when the zone is unknown (refused by validation).
    fn clock(&self) -> Option<Clock> {
        match &self.time_zone {
            Some(name) => zone(name).map(Clock::Zone),
            None => Some(Clock::Offset(
                self.utc_offset
                    .as_deref()
                    .and_then(parse_offset)
                    .unwrap_or(0),
            )),
        }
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
        let clock = self.clock()?;
        // A day of margin on each side: offsets move by less than that.
        let first_day = clock.local_day(now.0.checked_sub(len)?)?.checked_sub(1)?;
        let last_day = clock.local_day(now.0)?.checked_add(1)?;
        let mut d = first_day;
        while d <= last_day {
            if let Some(date) = date_of_day(d)
                && self.matches_date(date)
                && let Some(start) = clock.instant(d, at)
                && start >= from.0
                && start < until.0
                && start <= now.0
                && now.0 < start.saturating_add(len)
            {
                return Some((Timestamp(start), Timestamp(start.saturating_add(len))));
            }
            d = d.checked_add(1)?;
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
        let clock = self.clock()?;
        let mut d = clock.local_day(after.0)?.checked_sub(1)?;
        for _ in 0..=max_days.saturating_add(1) {
            if let Some(date) = date_of_day(d)
                && self.matches_date(date)
                && let Some(start) = clock.instant(d, at)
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
