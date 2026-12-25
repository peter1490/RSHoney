//! A small `strftime` for templates (`{{ now | strftime("%b %e %H:%M") }}`).
//!
//! Day and month names come from a [`Locale`] in the dialect. Its default is the POSIX `C`
//! locale, which is a standard rather than a product trait; a dialect captured from a host
//! with another locale overrides it.

use serde::{Deserialize, Serialize};

/// Names used by `%a %A %b %B %p`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Locale {
    /// Abbreviated weekday names, Sunday first (7 entries).
    pub days_abbr: Vec<String>,
    /// Full weekday names, Sunday first (7 entries).
    pub days: Vec<String>,
    /// Abbreviated month names, January first (12 entries).
    pub months_abbr: Vec<String>,
    /// Full month names, January first (12 entries).
    pub months: Vec<String>,
    /// `%p` before and after noon.
    pub am_pm: [String; 2],
    /// Format used by `%c`.
    pub datetime: String,
}

impl Default for Locale {
    /// The POSIX `C` locale.
    fn default() -> Self {
        let v = |s: &[&str]| s.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        Self {
            days_abbr: v(&["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]),
            days: v(&[
                "Sunday",
                "Monday",
                "Tuesday",
                "Wednesday",
                "Thursday",
                "Friday",
                "Saturday",
            ]),
            months_abbr: v(&[
                "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
            ]),
            months: v(&[
                "January",
                "February",
                "March",
                "April",
                "May",
                "June",
                "July",
                "August",
                "September",
                "October",
                "November",
                "December",
            ]),
            am_pm: ["AM".to_owned(), "PM".to_owned()],
            datetime: "%a %b %e %H:%M:%S %Y".to_owned(),
        }
    }
}

/// Broken-down civil time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Civil {
    pub year: i64,
    /// 1–12.
    pub month: u32,
    /// 1–31.
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    /// 0 = Sunday.
    pub weekday: u32,
    /// 1–366.
    pub yday: u32,
}

/// Converts seconds since the epoch (already shifted to local time) to civil time.
pub fn civil_from_unix(secs: i64) -> Civil {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's days-to-civil algorithm.
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era.saturating_mul(400);
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y.saturating_add(1) } else { y };
    let weekday = (days.rem_euclid(7) + 4).rem_euclid(7);
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let cumulative = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let idx = usize::try_from(m - 1).unwrap_or(0).min(11);
    let mut yday = cumulative.get(idx).copied().unwrap_or(0) + d;
    if leap && m > 2 {
        yday += 1;
    }
    Civil {
        year,
        month: u32::try_from(m).unwrap_or(1),
        day: u32::try_from(d).unwrap_or(1),
        hour: u32::try_from(rem / 3600).unwrap_or(0),
        minute: u32::try_from((rem % 3600) / 60).unwrap_or(0),
        second: u32::try_from(rem % 60).unwrap_or(0),
        weekday: u32::try_from(weekday).unwrap_or(0),
        yday: u32::try_from(yday).unwrap_or(1),
    }
}

/// The ISO 8601 year and week: weeks begin on a Monday and belong to the year that holds
/// their Thursday.
fn iso_week(c: &Civil) -> (i64, u32) {
    let length = |year: i64| {
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        if leap { 366 } else { 365 }
    };
    // The day of the year on which this week's Thursday falls (from 1).
    let thursday = i64::from(c.yday) - i64::from((c.weekday + 6) % 7) + 3;
    let (year, day) = if thursday < 1 {
        let year = c.year.saturating_sub(1);
        (year, thursday + length(year))
    } else if thursday > length(c.year) {
        (c.year.saturating_add(1), thursday - length(c.year))
    } else {
        (c.year, thursday)
    };
    (year, u32::try_from((day - 1) / 7 + 1).unwrap_or(1))
}

fn name(list: &[String], idx: u32) -> &str {
    list.get(idx as usize).map(String::as_str).unwrap_or("?")
}

/// Formats `unix_secs` with `fmt`, at UTC offset `tz_offset_secs`, naming the zone `tz_name`.
///
/// Supported: `%a %A %b %h %B %c %C %d %e %g %G %H %I %j %k %l %m %M %n %p %P %r %S %s %t
/// %T %D %F %R %u %U %V %w %W %x %X %y %Y %z %Z %%`. Unknown conversions are copied literally. Output is bounded by the
/// format's length (each conversion expands to at most a few dozen bytes).
pub fn strftime(
    unix_secs: i64,
    fmt: &str,
    tz_offset_secs: i64,
    tz_name: &str,
    locale: &Locale,
) -> String {
    strftime_depth(unix_secs, fmt, tz_offset_secs, tz_name, locale, 0)
}

fn strftime_depth(
    unix_secs: i64,
    fmt: &str,
    tz_offset_secs: i64,
    tz_name: &str,
    locale: &Locale,
    depth: u8,
) -> String {
    let c = civil_from_unix(unix_secs.saturating_add(tz_offset_secs));
    let mut out = String::with_capacity(fmt.len() + 16);
    let mut chars = fmt.chars();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        let Some(spec) = chars.next() else {
            out.push('%');
            break;
        };
        let hour12 = match c.hour % 12 {
            0 => 12,
            h => h,
        };
        match spec {
            'a' => out.push_str(name(&locale.days_abbr, c.weekday)),
            'A' => out.push_str(name(&locale.days, c.weekday)),
            'b' | 'h' => out.push_str(name(&locale.months_abbr, c.month.saturating_sub(1))),
            'B' => out.push_str(name(&locale.months, c.month.saturating_sub(1))),
            'c' if depth == 0 => out.push_str(&strftime_depth(
                unix_secs,
                &locale.datetime,
                tz_offset_secs,
                tz_name,
                locale,
                1,
            )),
            'd' => out.push_str(&format!("{:02}", c.day)),
            'e' => out.push_str(&format!("{:>2}", c.day)),
            'H' => out.push_str(&format!("{:02}", c.hour)),
            'I' => out.push_str(&format!("{hour12:02}")),
            'j' => out.push_str(&format!("{:03}", c.yday)),
            'k' => out.push_str(&format!("{:>2}", c.hour)),
            'l' => out.push_str(&format!("{hour12:>2}")),
            'm' => out.push_str(&format!("{:02}", c.month)),
            'M' => out.push_str(&format!("{:02}", c.minute)),
            'n' => out.push('\n'),
            'p' => out.push_str(if c.hour < 12 {
                &locale.am_pm[0]
            } else {
                &locale.am_pm[1]
            }),
            'S' => out.push_str(&format!("{:02}", c.second)),
            'C' => out.push_str(&format!("{:02}", c.year.div_euclid(100))),
            'P' => out.push_str(&locale.am_pm[usize::from(c.hour >= 12)].to_ascii_lowercase()),
            'r' => out.push_str(&format!(
                "{hour12:02}:{:02}:{:02} {}",
                c.minute,
                c.second,
                locale.am_pm[usize::from(c.hour >= 12)]
            )),
            'x' => out.push_str(&format!(
                "{:02}/{:02}/{:02}",
                c.month,
                c.day,
                c.year.rem_euclid(100)
            )),
            'X' => out.push_str(&format!("{:02}:{:02}:{:02}", c.hour, c.minute, c.second)),
            // Weeks that begin on a Sunday, and on a Monday.
            'U' => out.push_str(&format!("{:02}", (c.yday + 6 - c.weekday.min(6)) / 7)),
            'W' => out.push_str(&format!("{:02}", (c.yday + 6 - (c.weekday + 6) % 7) / 7)),
            'V' => out.push_str(&format!("{:02}", iso_week(&c).1)),
            'G' => out.push_str(&iso_week(&c).0.to_string()),
            'g' => out.push_str(&format!("{:02}", iso_week(&c).0.rem_euclid(100))),
            's' => out.push_str(&unix_secs.to_string()),
            't' => out.push('\t'),
            'T' => out.push_str(&format!("{:02}:{:02}:{:02}", c.hour, c.minute, c.second)),
            'D' => out.push_str(&format!(
                "{:02}/{:02}/{:02}",
                c.month,
                c.day,
                c.year.rem_euclid(100)
            )),
            'F' => out.push_str(&format!("{}-{:02}-{:02}", c.year, c.month, c.day)),
            'R' => out.push_str(&format!("{:02}:{:02}", c.hour, c.minute)),
            'u' => out.push_str(&(if c.weekday == 0 { 7 } else { c.weekday }).to_string()),
            'w' => out.push_str(&c.weekday.to_string()),
            'y' => out.push_str(&format!("{:02}", c.year.rem_euclid(100))),
            'Y' => out.push_str(&c.year.to_string()),
            'z' => {
                let sign = if tz_offset_secs < 0 { '-' } else { '+' };
                let a = tz_offset_secs.unsigned_abs();
                out.push_str(&format!("{sign}{:02}{:02}", a / 3600, (a % 3600) / 60));
            }
            'Z' => out.push_str(tz_name),
            // GNU's `%:z`.
            ':' if chars.clone().next() == Some('z') => {
                chars.next();
                let sign = if tz_offset_secs < 0 { '-' } else { '+' };
                let a = tz_offset_secs.unsigned_abs();
                out.push_str(&format!("{sign}{:02}:{:02}", a / 3600, (a % 3600) / 60));
            }
            '%' => out.push('%'),
            other => {
                out.push('%');
                out.push(other);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_and_known_dates() {
        let l = Locale::default();
        assert_eq!(
            strftime(0, "%a %b %e %H:%M:%S %Y", 0, "UTC", &l),
            "Thu Jan  1 00:00:00 1970"
        );
        // 2026-01-01T00:00:00Z was a Thursday.
        assert_eq!(
            strftime(1_767_225_600, "%F %T %a %j", 0, "UTC", &l),
            "2026-01-01 00:00:00 Thu 001"
        );
        // 2024-02-29 (leap day), 13:05 at +01:00.
        assert_eq!(
            strftime(1_709_208_300, "%d/%m/%Y %H:%M %z %Z", 3600, "CET", &l),
            "29/02/2024 13:05 +0100 CET"
        );
        assert_eq!(strftime(1_709_208_300, "%j", 0, "UTC", &l), "060");
        assert_eq!(strftime(0, "%c", 0, "UTC", &l), "Thu Jan  1 00:00:00 1970");
        assert_eq!(strftime(0, "100%% %q", 0, "UTC", &l), "100% %q");
    }

    #[test]
    fn negative_and_extreme_values_do_not_panic() {
        let l = Locale::default();
        for t in [i64::MIN, i64::MIN / 2, -1, i64::MAX / 2, i64::MAX] {
            let _ = strftime(t, "%c %j %z", i64::MAX, "X", &l);
        }
    }
}
