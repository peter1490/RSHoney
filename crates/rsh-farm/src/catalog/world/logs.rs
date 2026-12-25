//! Log files of a world's log streams.
//!
//! A world records events (when, what, with which fields) and no line format: the format is
//! the product's, so it comes from the descriptor ([`LogLayout`]).

use std::collections::BTreeMap;

use rsh_world::calendar::{DAY, civil_from_days, weekday_of_days};
use rsh_world::model::LogEntry;
use serde::Deserialize;

/// Month names of the `C` locale.
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
/// Day names of the `C` locale, Monday first (as [`rsh_world::calendar::Weekday`] counts).
const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
/// Longest rendered line.
const MAX_LINE: usize = 4096;

/// How a log stream becomes a file.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogLayout {
    /// Time format: `%Y %m %d %H %M %S %b %a %e %z %%`, in the world's local time.
    pub time: String,
    /// Line template: `{time}`, `{host}`, `{event}`, `{fields}` and `{<field name>}`.
    pub line: String,
    /// Template of one field in `{fields}`: `{key}`, `{value}`.
    #[serde(default = "default_field")]
    pub field: String,
    /// Between fields.
    #[serde(default = "default_separator")]
    pub separator: String,
    /// Line template by event name (instead of `line`).
    #[serde(default)]
    pub events: BTreeMap<String, String>,
    /// Name of an older segment's file, with `{path}` and `{n}` (1 = the newest old one).
    /// Absent: every entry is in the file at the stream's path.
    #[serde(default)]
    pub rotated: Option<String>,
}

fn default_field() -> String {
    "{key}={value}".into()
}

fn default_separator() -> String {
    " ".into()
}

/// `unix` seconds rendered with `fmt` in a zone `offset_minutes` east of UTC.
pub fn format_time(fmt: &str, unix: i64, offset_minutes: i64) -> String {
    let local = unix.saturating_add(offset_minutes.saturating_mul(60));
    let days = local.div_euclid(DAY);
    let seconds = local.rem_euclid(DAY);
    let (year, month, day) = civil_from_days(days);
    let (hour, minute, second) = (seconds / 3600, (seconds / 60) % 60, seconds % 60);
    let month_name = MONTHS
        .get(usize::from(month.saturating_sub(1)))
        .copied()
        .unwrap_or("Jan");
    let weekday = usize::try_from(weekday_of_days(days).index()).unwrap_or(0);
    let day_name = DAYS.get(weekday % 7).copied().unwrap_or("Mon");
    let mut out = String::with_capacity(fmt.len().saturating_add(16));
    let mut chars = fmt.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('Y') => out.push_str(&format!("{year:04}")),
            Some('m') => out.push_str(&format!("{month:02}")),
            Some('d') => out.push_str(&format!("{day:02}")),
            Some('e') => out.push_str(&format!("{day:>2}")),
            Some('H') => out.push_str(&format!("{hour:02}")),
            Some('M') => out.push_str(&format!("{minute:02}")),
            Some('S') => out.push_str(&format!("{second:02}")),
            Some('b') => out.push_str(month_name),
            Some('a') => out.push_str(day_name),
            Some('z') => {
                let sign = if offset_minutes < 0 { '-' } else { '+' };
                let m = offset_minutes.unsigned_abs();
                out.push_str(&format!("{sign}{:02}{:02}", m / 60, m % 60));
            }
            Some('%') => out.push('%'),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    out
}

/// `text` without control characters: one field cannot start another line.
fn one_line(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

/// Replaces each `{name}` of `template` by its value, once (values are not expanded again).
fn expand(template: &str, value_of: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        let (head, tail) = rest.split_at(start);
        out.push_str(head);
        match tail.get(1..).and_then(|t| t.find('}').map(|e| (t, e))) {
            Some((t, end)) => {
                let name = t.get(..end).unwrap_or_default();
                match value_of(name) {
                    Some(v) => out.push_str(&v),
                    None => {
                        out.push('{');
                        out.push_str(name);
                        out.push('}');
                    }
                }
                rest = t.get(end.saturating_add(1)..).unwrap_or_default();
            }
            None => {
                out.push_str(tail);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// One line of `entry` (without line ending).
pub fn render_line(
    layout: &LogLayout,
    entry: &LogEntry,
    host: &str,
    offset_minutes: i64,
) -> String {
    let fields = entry
        .fields
        .iter()
        .map(|(k, v)| {
            expand(&layout.field, |name| match name {
                "key" => Some(one_line(k)),
                "value" => Some(one_line(v)),
                _ => None,
            })
        })
        .collect::<Vec<_>>()
        .join(&layout.separator);
    let template = layout.events.get(&entry.event).unwrap_or(&layout.line);
    let time = format_time(&layout.time, entry.at.unix_seconds(), offset_minutes);
    let mut line = expand(template, |name| match name {
        "time" => Some(time.clone()),
        "host" => Some(host.to_owned()),
        "event" => Some(one_line(&entry.event)),
        "fields" => Some(fields.clone()),
        other => entry.fields.get(other).map(|v| one_line(v)),
    });
    if line.len() > MAX_LINE {
        let mut end = MAX_LINE;
        while !line.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        line.truncate(end);
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_rendered_in_the_offset() {
        // 2026-03-04T23:05:09Z, a Wednesday.
        let t = 1_772_665_509;
        assert_eq!(
            format_time("%Y-%m-%d %H:%M:%S %z", t, 0),
            "2026-03-04 23:05:09 +0000"
        );
        assert_eq!(format_time("%a %b %e %H:%M", t, 60), "Thu Mar  5 00:05");
        assert_eq!(format_time("%z %% %q %", t, -90), "-0130 % %q %");
    }

    #[test]
    fn lines_follow_the_layout_and_stay_one_line() {
        let layout = LogLayout {
            time: "%H:%M".into(),
            line: "{time} {host} {event}: {fields}".into(),
            field: default_field(),
            separator: ", ".into(),
            events: BTreeMap::from([(
                "login".into(),
                "{time} in {user} from {from} {nope}".into(),
            )]),
            rotated: None,
        };
        let entry = |event: &str| LogEntry {
            at: rsh_core::Timestamp::from_unix_seconds(3660).unwrap_or_else(|| panic!("time")),
            event: event.into(),
            fields: BTreeMap::from([
                ("user".into(), "bob\n{time}".into()),
                ("from".into(), "192.0.2.1".into()),
            ]),
        };
        assert_eq!(
            render_line(&layout, &entry("cron"), "h1", 0),
            "01:01 h1 cron: from=192.0.2.1, user=bob{time}"
        );
        assert_eq!(
            render_line(&layout, &entry("login"), "h1", 0),
            "01:01 in bob{time} from 192.0.2.1 {nope}"
        );
    }

    proptest::proptest! {
        #[test]
        fn any_format_renders(fmt in ".{0,40}", t in -4_000_000_000i64..4_000_000_000, o in -1000i64..1000) {
            let _ = format_time(&fmt, t, o);
        }
    }
}
