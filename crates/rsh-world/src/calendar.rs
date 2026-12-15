//! Civil time without a time-zone database: dates, explicit zone rules, holidays and working
//! hours, all as data.
//!
//! The world must be byte-identical whatever the machine's or a library's tz database says, so
//! an organisation's zone is stored as an explicit rule (standard offset plus an optional
//! daylight-saving rule) beside its IANA name. The rule is data from the country pack and can be
//! replaced; the IANA name is what the persona exports.
//!
//! All instants are Unix seconds (`i64`, UTC). Arithmetic saturates: no input can overflow.

use serde::{Deserialize, Serialize};

use crate::rng::Rng;

/// Seconds per day.
pub const DAY: i64 = 86_400;
/// Seconds per hour.
pub const HOUR: i64 = 3_600;
/// Seconds per minute.
pub const MINUTE: i64 = 60;

/// Day of the week.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Weekday {
    /// Monday.
    Monday,
    /// Tuesday.
    Tuesday,
    /// Wednesday.
    Wednesday,
    /// Thursday.
    Thursday,
    /// Friday.
    Friday,
    /// Saturday.
    Saturday,
    /// Sunday.
    Sunday,
}

impl Weekday {
    /// All days, Monday first.
    pub const ALL: [Weekday; 7] = [
        Weekday::Monday,
        Weekday::Tuesday,
        Weekday::Wednesday,
        Weekday::Thursday,
        Weekday::Friday,
        Weekday::Saturday,
        Weekday::Sunday,
    ];

    /// Monday = 0 … Sunday = 6.
    pub fn index(self) -> i64 {
        match self {
            Weekday::Monday => 0,
            Weekday::Tuesday => 1,
            Weekday::Wednesday => 2,
            Weekday::Thursday => 3,
            Weekday::Friday => 4,
            Weekday::Saturday => 5,
            Weekday::Sunday => 6,
        }
    }

    /// From Monday = 0 … Sunday = 6 (taken modulo 7).
    pub fn from_index(i: i64) -> Weekday {
        Weekday::ALL[usize::try_from(i.rem_euclid(7)).unwrap_or(0)]
    }
}

/// A civil date.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    /// Year.
    pub year: i64,
    /// Month 1–12.
    pub month: u8,
    /// Day 1–31.
    pub day: u8,
}

impl Date {
    /// Builds a date, `None` when the day does not exist.
    pub fn new(year: i64, month: u8, day: u8) -> Option<Date> {
        if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
            return None;
        }
        Some(Date { year, month, day })
    }

    /// Days since 1970-01-01.
    pub fn days(self) -> i64 {
        days_from_civil(self.year, self.month, self.day)
    }

    /// The date `days` after 1970-01-01.
    pub fn from_days(days: i64) -> Date {
        let (year, month, day) = civil_from_days(days);
        Date { year, month, day }
    }

    /// Day of the week.
    pub fn weekday(self) -> Weekday {
        weekday_of_days(self.days())
    }

    /// Parses `YYYY-MM-DD`.
    pub fn parse(s: &str) -> Option<Date> {
        let mut parts = s.splitn(3, '-');
        let y = parts.next()?.parse::<i64>().ok()?;
        let m = parts.next()?.parse::<u8>().ok()?;
        let d = parts.next()?.parse::<u8>().ok()?;
        if !(1..=9999).contains(&y) {
            return None;
        }
        Date::new(y, m, d)
    }

    /// Midnight UTC of this date, in Unix seconds.
    pub fn midnight_utc(self) -> i64 {
        self.days().saturating_mul(DAY)
    }
}

impl std::fmt::Display for Date {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl Serialize for Date {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Date {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        Date::parse(&s).ok_or_else(|| serde::de::Error::custom("expected a date YYYY-MM-DD"))
    }
}

/// Leap year in the proleptic Gregorian calendar.
pub fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Number of days in a month (0 for an invalid month).
pub fn days_in_month(year: i64, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 (H. Hinnant's algorithm). Years are clamped to ±1 000 000.
pub fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let year = year.clamp(-1_000_000, 1_000_000);
    let m = i64::from(month.clamp(1, 12));
    let d = i64::from(day.clamp(1, 31));
    let y = if m <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil date of a day count (inverse of [`days_from_civil`]). Clamped to ±300 000 000 days.
pub fn civil_from_days(days: i64) -> (i64, u8, u8) {
    let z = days.clamp(-300_000_000, 300_000_000) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (
        y,
        u8::try_from(m).unwrap_or(1),
        u8::try_from(d).unwrap_or(1),
    )
}

/// Weekday of a day count.
pub fn weekday_of_days(days: i64) -> Weekday {
    // 1970-01-01 was a Thursday (index 3).
    Weekday::from_index(days + 3)
}

/// Easter Sunday (Gregorian, anonymous algorithm).
pub fn easter(year: i64) -> Date {
    let a = year.rem_euclid(19);
    let b = year.div_euclid(100);
    let c = year.rem_euclid(100);
    let d = b / 4;
    let e = b % 4;
    let f = (b + 8) / 25;
    let g = (b - f + 1) / 3;
    let h = (19 * a + b - d - g + 15).rem_euclid(30);
    let i = c / 4;
    let k = c % 4;
    let l = (32 + 2 * e + 2 * i - h - k).rem_euclid(7);
    let m = (a + 11 * h + 22 * l) / 451;
    let month = (h + l - 7 * m + 114) / 31;
    let day = (h + l - 7 * m + 114) % 31 + 1;
    Date {
        year,
        month: u8::try_from(month).unwrap_or(4),
        day: u8::try_from(day).unwrap_or(1),
    }
}

/// Which occurrence of a weekday in a month.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Nth {
    /// First.
    First,
    /// Second.
    Second,
    /// Third.
    Third,
    /// Fourth.
    Fourth,
    /// Last.
    Last,
}

/// The `nth` `weekday` of `month` in `year`.
pub fn nth_weekday(year: i64, month: u8, nth: Nth, weekday: Weekday) -> Date {
    let first = days_from_civil(year, month, 1);
    let first_wd = weekday_of_days(first).index();
    let offset = (weekday.index() - first_wd).rem_euclid(7);
    let k = match nth {
        Nth::First => 0,
        Nth::Second => 1,
        Nth::Third => 2,
        Nth::Fourth => 3,
        Nth::Last => {
            let last = days_from_civil(year, month, days_in_month(year, month));
            let last_wd = weekday_of_days(last).index();
            let back = (last_wd - weekday.index()).rem_euclid(7);
            return Date::from_days(last - back);
        }
    };
    Date::from_days(first + offset + 7 * k)
}

/// What the time of day of a daylight-saving transition is measured in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionBasis {
    /// Universal time.
    Utc,
    /// Local time as shown on clocks just before the transition.
    LocalWall,
}

/// One daylight-saving transition: the `nth` `weekday` of `month` at `minutes` after midnight.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    /// Month 1–12.
    pub month: u8,
    /// Occurrence.
    pub nth: Nth,
    /// Day of the week.
    pub weekday: Weekday,
    /// Minutes after midnight.
    pub minutes: i64,
    /// What `minutes` is measured in.
    pub basis: TransitionBasis,
}

/// Daylight-saving rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DstRule {
    /// Minutes added to the standard offset during daylight time.
    pub save_minutes: i64,
    /// Start of daylight time.
    pub start: Transition,
    /// End of daylight time.
    pub end: Transition,
}

/// An explicit time-zone rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneRule {
    /// IANA name exported in personas (`Europe/Paris`).
    pub iana: String,
    /// Standard offset from UTC, minutes.
    pub standard_offset_minutes: i64,
    /// Daylight-saving rule, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst: Option<DstRule>,
}

impl ZoneRule {
    /// UTC.
    pub fn utc() -> Self {
        Self {
            iana: "UTC".into(),
            standard_offset_minutes: 0,
            dst: None,
        }
    }

    fn transition_utc(&self, year: i64, t: &Transition, offset_before_min: i64) -> i64 {
        let date = nth_weekday(year, t.month, t.nth, t.weekday);
        let at = date
            .midnight_utc()
            .saturating_add(t.minutes.saturating_mul(MINUTE));
        match t.basis {
            TransitionBasis::Utc => at,
            TransitionBasis::LocalWall => {
                at.saturating_sub(offset_before_min.saturating_mul(MINUTE))
            }
        }
    }

    /// Offset from UTC in effect at the instant `utc`, minutes.
    pub fn offset_minutes_at(&self, utc: i64) -> i64 {
        let std = self.standard_offset_minutes;
        let Some(dst) = &self.dst else {
            return std;
        };
        let (year, _, _) = civil_from_days(
            utc.saturating_add(std.saturating_mul(MINUTE))
                .div_euclid(DAY),
        );
        let daylight = std.saturating_add(dst.save_minutes);
        let start = self.transition_utc(year, &dst.start, std);
        let end = self.transition_utc(year, &dst.end, daylight);
        let in_dst = if start <= end {
            utc >= start && utc < end
        } else {
            utc >= start || utc < end
        };
        if in_dst { daylight } else { std }
    }

    /// Local wall-clock seconds for the instant `utc`.
    pub fn to_local(&self, utc: i64) -> i64 {
        utc.saturating_add(self.offset_minutes_at(utc).saturating_mul(MINUTE))
    }

    /// The instant whose local wall-clock time is `local`. In a gap the later offset applies;
    /// in an overlap, the first occurrence.
    pub fn to_utc(&self, local: i64) -> i64 {
        let guess = local.saturating_sub(self.standard_offset_minutes.saturating_mul(MINUTE));
        let off1 = self.offset_minutes_at(guess);
        let utc1 = local.saturating_sub(off1.saturating_mul(MINUTE));
        let off2 = self.offset_minutes_at(utc1);
        if off2 == off1 {
            // Prefer the earlier instant in an overlap.
            let alt_off = if off1 == self.standard_offset_minutes {
                self.dst
                    .as_ref()
                    .map(|d| self.standard_offset_minutes.saturating_add(d.save_minutes))
            } else {
                Some(self.standard_offset_minutes)
            };
            if let Some(alt) = alt_off {
                let utc_alt = local.saturating_sub(alt.saturating_mul(MINUTE));
                if utc_alt < utc1 && self.offset_minutes_at(utc_alt) == alt {
                    return utc_alt;
                }
            }
            utc1
        } else {
            local.saturating_sub(off2.saturating_mul(MINUTE))
        }
    }

    /// Local civil date of the instant `utc`.
    pub fn local_date(&self, utc: i64) -> Date {
        Date::from_days(self.to_local(utc).div_euclid(DAY))
    }

    /// Local minutes after midnight of the instant `utc`.
    pub fn local_minute_of_day(&self, utc: i64) -> i64 {
        self.to_local(utc).rem_euclid(DAY) / MINUTE
    }
}

/// A public holiday rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case", deny_unknown_fields)]
pub enum HolidayRule {
    /// Same date every year.
    Fixed {
        /// Name (documentation only).
        name: String,
        /// Month.
        month: u8,
        /// Day.
        day: u8,
    },
    /// Relative to Easter Sunday.
    Easter {
        /// Name.
        name: String,
        /// Days after Easter Sunday (negative before).
        offset_days: i64,
    },
    /// The nth weekday of a month.
    NthWeekday {
        /// Name.
        name: String,
        /// Month.
        month: u8,
        /// Occurrence.
        nth: Nth,
        /// Day of the week.
        weekday: Weekday,
    },
}

impl HolidayRule {
    /// The holiday's date in `year`, if it exists that year.
    pub fn date_in(&self, year: i64) -> Option<Date> {
        match self {
            HolidayRule::Fixed { month, day, .. } => Date::new(year, *month, *day),
            HolidayRule::Easter { offset_days, .. } => Some(Date::from_days(
                easter(year).days().saturating_add(*offset_days),
            )),
            HolidayRule::NthWeekday {
                month,
                nth,
                weekday,
                ..
            } => {
                if (1..=12).contains(month) {
                    Some(nth_weekday(year, *month, *nth, *weekday))
                } else {
                    None
                }
            }
        }
    }
}

/// Working days, hours and holidays of an organisation, in its zone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkCalendar {
    /// Zone rule.
    pub zone: ZoneRule,
    /// Working days.
    pub working_days: Vec<Weekday>,
    /// Start of the working day, local minutes after midnight.
    pub day_start_minutes: i64,
    /// End of the working day, local minutes after midnight.
    pub day_end_minutes: i64,
    /// Public holidays.
    pub holidays: Vec<HolidayRule>,
    /// Maintenance window start, local minutes after midnight (patches, reboots).
    pub maintenance_start_minutes: i64,
    /// Maintenance window end, local minutes after midnight.
    pub maintenance_end_minutes: i64,
}

impl WorkCalendar {
    /// Whether the local date is a public holiday.
    pub fn is_holiday(&self, date: Date) -> bool {
        self.holidays
            .iter()
            .any(|h| h.date_in(date.year) == Some(date))
    }

    /// Whether the local date is a working day.
    pub fn is_working_day(&self, date: Date) -> bool {
        self.working_days.contains(&date.weekday()) && !self.is_holiday(date)
    }

    /// Whether the instant falls inside working hours on a working day.
    pub fn is_working_time(&self, utc: i64) -> bool {
        let date = self.zone.local_date(utc);
        let minute = self.zone.local_minute_of_day(utc);
        self.is_working_day(date)
            && minute >= self.day_start_minutes
            && minute < self.day_end_minutes
    }

    /// A working instant in `[from, to]`, shaped like office activity (morning and afternoon
    /// peaks); `None` when the interval has no working day.
    pub fn sample_working_instant(&self, rng: &mut Rng, from: i64, to: i64) -> Option<i64> {
        if to < from {
            return None;
        }
        let first_day = self.zone.to_local(from).div_euclid(DAY);
        let last_day = self.zone.to_local(to).div_euclid(DAY);
        let span = last_day.saturating_sub(first_day);
        // Random probes first, then a deterministic scan so short intervals still succeed.
        for attempt in 0..48 {
            let day = if attempt < 40 {
                first_day.saturating_add(rng.range_i64(0, span))
            } else {
                first_day.saturating_add(i64::from(attempt - 40) * span.max(1) / 8)
            };
            if !self.is_working_day(Date::from_days(day)) {
                continue;
            }
            let minute = self.office_minute(rng);
            let local = day
                .saturating_mul(DAY)
                .saturating_add(minute.saturating_mul(MINUTE))
                .saturating_add(rng.range_i64(0, 59));
            let utc = self.zone.to_utc(local);
            if utc >= from && utc <= to {
                return Some(utc);
            }
        }
        // Fallback: scan every day (bounded by the interval's length, capped at 4 years).
        let mut day = first_day;
        let stop = last_day.min(first_day.saturating_add(4 * 366));
        while day <= stop {
            if self.is_working_day(Date::from_days(day)) {
                for _ in 0..8 {
                    let minute = self.office_minute(rng);
                    let local = day.saturating_mul(DAY).saturating_add(minute * MINUTE);
                    let utc = self.zone.to_utc(local);
                    if utc >= from && utc <= to {
                        return Some(utc);
                    }
                }
            }
            day += 1;
        }
        None
    }

    /// Minute of day inside working hours with two activity peaks.
    fn office_minute(&self, rng: &mut Rng) -> i64 {
        let start = self.day_start_minutes;
        let end = self.day_end_minutes.max(start + 60);
        let len = end - start;
        // Two peaks: a third and three quarters of the way through the day.
        let centre = if rng.chance(500) {
            start + len / 3
        } else {
            start + len * 3 / 4
        };
        let spread = len / 3;
        let a = rng.range_i64(-spread, spread);
        let b = rng.range_i64(-spread, spread);
        (centre + (a + b) / 2).clamp(start, end - 1)
    }

    /// The first working instant at least `min_delay` and about `typical_delay` after `after`,
    /// staying before `limit`. Replies and follow-ups use it.
    pub fn working_after(
        &self,
        rng: &mut Rng,
        after: i64,
        min_delay: i64,
        typical_delay: i64,
        limit: i64,
    ) -> Option<i64> {
        let delay = rng.skewed(
            min_delay.max(0),
            typical_delay.max(min_delay).saturating_mul(3),
            1,
        );
        let candidate = after.saturating_add(delay);
        if candidate > limit {
            return None;
        }
        if self.is_working_time(candidate) {
            return Some(candidate);
        }
        // Next working day, early in the morning.
        let first = self.zone.to_local(candidate).div_euclid(DAY);
        for day in (first..).take(30) {
            let date = Date::from_days(day);
            let minute_now = self.zone.local_minute_of_day(candidate);
            let same_day = day == self.zone.to_local(candidate).div_euclid(DAY);
            if self.is_working_day(date) && !(same_day && minute_now >= self.day_end_minutes) {
                let start_min = if same_day {
                    minute_now.max(self.day_start_minutes)
                } else {
                    self.day_start_minutes
                };
                let minute = start_min + rng.range_i64(0, 90);
                let local = day.saturating_mul(DAY).saturating_add(minute * MINUTE);
                let utc = self.zone.to_utc(local);
                if utc > after && utc <= limit && self.is_working_time(utc) {
                    return Some(utc);
                }
            }
        }
        None
    }

    /// An instant inside the maintenance window on the local date `date`.
    pub fn maintenance_instant(&self, rng: &mut Rng, date: Date) -> i64 {
        let start = self.maintenance_start_minutes;
        let end = self.maintenance_end_minutes.max(start + 1);
        let minute = rng.range_i64(start, end - 1);
        let local = date
            .days()
            .saturating_mul(DAY)
            .saturating_add(minute * MINUTE)
            .saturating_add(rng.range_i64(0, 59));
        self.zone.to_utc(local)
    }

    /// The first maintenance instant at least `min_delay` after `after`, preferring the
    /// organisation's non-working days for half of the cases.
    pub fn maintenance_after(&self, rng: &mut Rng, after: i64, min_delay: i64) -> i64 {
        let base = after.saturating_add(min_delay.max(0));
        let mut day = self.zone.to_local(base).div_euclid(DAY);
        let prefer_weekend = rng.chance(500);
        for _ in 0..14 {
            let date = Date::from_days(day);
            let ok = !prefer_weekend || !self.is_working_day(date);
            if ok {
                let t = self.maintenance_instant(rng, date);
                if t >= base {
                    return t;
                }
            }
            day += 1;
        }
        let t = self.maintenance_instant(rng, Date::from_days(day));
        t.max(base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::Seed;

    fn paris() -> ZoneRule {
        ZoneRule {
            iana: "Europe/Paris".into(),
            standard_offset_minutes: 60,
            dst: Some(DstRule {
                save_minutes: 60,
                start: Transition {
                    month: 3,
                    nth: Nth::Last,
                    weekday: Weekday::Sunday,
                    minutes: 60,
                    basis: TransitionBasis::Utc,
                },
                end: Transition {
                    month: 10,
                    nth: Nth::Last,
                    weekday: Weekday::Sunday,
                    minutes: 60,
                    basis: TransitionBasis::Utc,
                },
            }),
        }
    }

    #[test]
    fn civil_round_trip() {
        for days in [-1_000_000i64, -1, 0, 1, 19_000, 20_800, 2_932_896] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(Date::from_days(0).weekday(), Weekday::Thursday);
        assert_eq!(Date::new(2026, 12, 14).unwrap().weekday(), Weekday::Monday);
        assert!(Date::new(2025, 2, 29).is_none());
        assert_eq!(Date::parse("2024-02-29").unwrap().to_string(), "2024-02-29");
    }

    #[test]
    fn easter_dates() {
        assert_eq!(easter(2024).to_string(), "2024-03-31");
        assert_eq!(easter(2025).to_string(), "2025-04-20");
        assert_eq!(easter(2026).to_string(), "2026-04-05");
    }

    #[test]
    fn nth_weekdays() {
        assert_eq!(
            nth_weekday(2026, 3, Nth::Last, Weekday::Sunday).to_string(),
            "2026-03-29"
        );
        assert_eq!(
            nth_weekday(2026, 11, Nth::Fourth, Weekday::Thursday).to_string(),
            "2026-11-26"
        );
        assert_eq!(
            nth_weekday(2026, 3, Nth::Second, Weekday::Sunday).to_string(),
            "2026-03-08"
        );
    }

    #[test]
    fn zone_offsets() {
        let z = paris();
        let winter = Date::new(2026, 1, 15).unwrap().midnight_utc();
        let summer = Date::new(2026, 7, 15).unwrap().midnight_utc();
        assert_eq!(z.offset_minutes_at(winter), 60);
        assert_eq!(z.offset_minutes_at(summer), 120);
        // Round trip through local time away from transitions.
        for t in [winter + 12 * HOUR, summer + 9 * HOUR] {
            assert_eq!(z.to_utc(z.to_local(t)), t);
        }
    }

    #[test]
    fn working_instants_follow_the_calendar() {
        let cal = WorkCalendar {
            zone: paris(),
            working_days: Weekday::ALL[..5].to_vec(),
            day_start_minutes: 8 * 60 + 30,
            day_end_minutes: 18 * 60,
            holidays: vec![HolidayRule::Fixed {
                name: "New Year".into(),
                month: 1,
                day: 1,
            }],
            maintenance_start_minutes: 60,
            maintenance_end_minutes: 300,
        };
        let mut rng = Seed(1).stream("cal");
        let from = Date::new(2025, 12, 20).unwrap().midnight_utc();
        let to = Date::new(2026, 1, 20).unwrap().midnight_utc();
        for _ in 0..500 {
            let t = cal.sample_working_instant(&mut rng, from, to).unwrap();
            assert!(cal.is_working_time(t), "{t}");
            assert!((from..=to).contains(&t));
            assert_ne!(cal.zone.local_date(t), Date::new(2026, 1, 1).unwrap());
        }
        // An interval with only a weekend has no working instant.
        let sat = Date::new(2026, 1, 3).unwrap().midnight_utc();
        assert_eq!(cal.sample_working_instant(&mut rng, sat, sat + DAY), None);
        let m = cal.maintenance_after(&mut rng, from, HOUR);
        assert!(m >= from + HOUR);
        let minute = cal.zone.local_minute_of_day(m);
        assert!((60..300).contains(&minute), "{minute}");
        let reply = cal
            .working_after(&mut rng, from + 3 * DAY, 10 * MINUTE, 2 * HOUR, to)
            .unwrap();
        assert!(cal.is_working_time(reply));
    }
}
