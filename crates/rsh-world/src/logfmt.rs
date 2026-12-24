//! Turning a log stream's structured entries into the lines a system writes.
//!
//! The format belongs to the product, so it comes from the catalogue ([`LineLayout`]) and is
//! carried by the world's log stream. The layout has the same shape as the one `rsh-farm`
//! configures, so either side renders the same lines.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::calendar::{DAY, civil_from_days, weekday_of_days};
use crate::model::{Host, LogEntry};

/// Month names of the `C` locale.
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
/// Day names of the `C` locale, Monday first.
const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
/// Longest rendered line, bytes.
pub const MAX_LINE: usize = 4096;

/// How a log stream becomes a file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineLayout {
    /// Time format: `%Y %m %d %H %k %M %S %b %a %e %z %%`, in the host's local time.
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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub events: BTreeMap<String, String>,
    /// Name of an older segment's file, with `{path}` and `{n}` (1 = the newest old one).
    /// Absent: every entry is in the file at the stream's path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
            Some('k') => out.push_str(&format!("{hour:>2}")),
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

/// The UTC offset as RFC 3339 writes it (`+01:00`).
pub fn rfc3339_offset(offset_minutes: i64) -> String {
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let m = offset_minutes.unsigned_abs();
    format!("{sign}{:02}:{:02}", m / 60, m % 60)
}

/// The start of the host that a process running at `at` dates from.
pub(crate) fn boot_before(host: &Host, at: i64) -> i64 {
    let last = host.last_boot.unix_seconds();
    let patched = host
        .patch
        .as_ref()
        .map(|p| p.installed.unix_seconds().saturating_add(3 * 60));
    [patched, Some(last)]
        .into_iter()
        .flatten()
        .filter(|t| *t <= at && *t <= last)
        .fold(host.installed.unix_seconds(), i64::max)
}

/// The process number of the daemon of log stream `stream` started at `start`.
pub(crate) fn daemon_pid(host: &str, stream: &str, start: i64) -> u32 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let minute = start.div_euclid(60).to_le_bytes();
    for b in host.bytes().chain(stream.bytes()).chain(minute) {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    300u32.saturating_add(u32::try_from(hash % 30_000).unwrap_or(0))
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

/// One line of `entry` (without line ending), at most [`MAX_LINE`] bytes.
pub fn render_line(
    layout: &LineLayout,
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
    use proptest::prelude::*;
    use rsh_core::Timestamp;

    fn at(s: i64) -> Timestamp {
        Timestamp::from_unix_seconds(s).unwrap_or(Timestamp::UNIX_EPOCH)
    }

    #[test]
    fn times_and_offsets_are_rendered_in_local_time() {
        // 2026-03-04T23:05:09Z, a Wednesday.
        let t = 1_772_665_509;
        assert_eq!(
            format_time("%Y-%m-%d %H:%M:%S %z", t, 0),
            "2026-03-04 23:05:09 +0000"
        );
        assert_eq!(format_time("%a %b %e %H:%M", t, 60), "Thu Mar  5 00:05");
        assert_eq!(format_time("%d %k:%M", t, 60), "05  0:05");
        assert_eq!(rfc3339_offset(60), "+01:00");
        assert_eq!(rfc3339_offset(-330), "-05:30");
    }

    #[test]
    fn a_field_cannot_add_a_line() {
        let layout = LineLayout {
            time: "%H:%M".into(),
            line: "{time} {host} {who}".into(),
            field: default_field(),
            separator: default_separator(),
            events: BTreeMap::new(),
            rotated: None,
        };
        let entry = LogEntry {
            at: at(0),
            event: "e".into(),
            fields: BTreeMap::from([("who".into(), "a\n00:00 forged\r".into())]),
        };
        assert_eq!(
            render_line(&layout, &entry, "h", 0),
            "00:00 h a00:00 forged"
        );
    }

    proptest! {
        #[test]
        fn any_template_and_field_stay_one_bounded_line(
            line in "\\PC{0,80}", time in "\\PC{0,20}", value in any::<String>(), t in any::<i64>(),
        ) {
            let layout = LineLayout {
                time,
                line,
                field: default_field(),
                separator: default_separator(),
                events: BTreeMap::new(),
                rotated: None,
            };
            let entry = LogEntry {
                at: at(t.rem_euclid(4_000_000_000)),
                event: "e".into(),
                fields: BTreeMap::from([("v".into(), value)]),
            };
            let out = render_line(&layout, &entry, "h", 120);
            prop_assert!(out.len() <= MAX_LINE);
            prop_assert!(!out.contains('\n'));
        }
    }
}
