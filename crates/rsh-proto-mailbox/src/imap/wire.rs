//! Response encoding: strings, mailbox names, flag lists and dates.

use crate::persona::{DayPadding, MailboxQuoting};
use crate::store::MailDate;

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// How strings are written.
#[derive(Clone, Copy, Debug)]
pub(crate) struct StringStyle {
    /// Longest string sent quoted.
    pub max_quoted: usize,
    /// 8-bit bytes may appear in quoted strings (UTF-8 mailbox encoding).
    pub allow_8bit: bool,
}

fn needs_literal(s: &[u8], st: StringStyle) -> bool {
    s.len() > st.max_quoted
        || s.iter()
            .any(|&b| b == b'\r' || b == b'\n' || b == 0 || (b >= 0x80 && !st.allow_8bit))
}

/// Writes `s` as a quoted string, or as a literal when it cannot be quoted.
pub(crate) fn string(out: &mut Vec<u8>, s: &[u8], st: StringStyle) {
    if needs_literal(s, st) {
        literal(out, s);
        return;
    }
    out.push(b'"');
    for &b in s {
        if b == b'"' || b == b'\\' {
            out.push(b'\\');
        }
        out.push(b);
    }
    out.push(b'"');
}

/// Writes `s` as a literal.
pub(crate) fn literal(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(format!("{{{}}}\r\n", s.len()).as_bytes());
    out.extend_from_slice(s);
}

/// Writes `s` as a literal8 (`~{n}`, RFC 3516) when it holds a NUL, else as a literal.
pub(crate) fn literal8(out: &mut Vec<u8>, s: &[u8]) {
    if s.contains(&0) {
        out.push(b'~');
    }
    literal(out, s);
}

/// Writes `NIL` or a string.
pub(crate) fn nstring(out: &mut Vec<u8>, s: Option<&[u8]>, st: StringStyle) {
    match s {
        None => out.extend_from_slice(b"NIL"),
        Some(s) => string(out, s, st),
    }
}

fn is_astring_char(b: u8) -> bool {
    b.is_ascii_graphic() && !matches!(b, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\')
}

/// Writes a mailbox name (already encoded for the wire).
pub(crate) fn mailbox(out: &mut Vec<u8>, name: &[u8], quoting: MailboxQuoting, st: StringStyle) {
    let atom_ok = !name.is_empty()
        && name.iter().all(|&b| is_astring_char(b))
        && !name.eq_ignore_ascii_case(b"NIL");
    if quoting == MailboxQuoting::WhenNeeded && atom_ok {
        out.extend_from_slice(name);
    } else {
        string(out, name, st);
    }
}

/// Writes an atom when possible, a string otherwise (header-field names echoed in sections).
pub(crate) fn astring(out: &mut Vec<u8>, s: &[u8], st: StringStyle) {
    if !s.is_empty() && s.iter().all(|&b| is_astring_char(b)) && !s.eq_ignore_ascii_case(b"NIL") {
        out.extend_from_slice(s);
    } else {
        string(out, s, st);
    }
}

/// `dd-Mon-yyyy hh:mm:ss +zzzz` (without quotes).
pub(crate) fn date_time(d: MailDate, pad: DayPadding) -> String {
    let off = i64::from(d.offset_minutes);
    let local = d.unix.saturating_add(off.saturating_mul(60));
    let days = local.div_euclid(86_400);
    let secs = local.rem_euclid(86_400);
    let (y, m, day) = crate::search::civil_from_days(days);
    let mon = MONTHS
        .get(m.saturating_sub(1) as usize)
        .copied()
        .unwrap_or("Jan");
    let sign = if off < 0 { '-' } else { '+' };
    let a = off.abs();
    let dd = match pad {
        DayPadding::Space => format!("{day:>2}"),
        DayPadding::Zero => format!("{day:02}"),
    };
    format!(
        "{dd}-{mon}-{y:04} {:02}:{:02}:{:02} {sign}{:02}{:02}",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60,
        a / 60,
        a % 60
    )
}

/// Space-separated flags.
pub(crate) fn flags(f: &[String]) -> String {
    f.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ST: StringStyle = StringStyle {
        max_quoted: 16,
        allow_8bit: false,
    };

    fn s(f: impl Fn(&mut Vec<u8>)) -> String {
        let mut v = Vec::new();
        f(&mut v);
        String::from_utf8_lossy(&v).into_owned()
    }

    #[test]
    fn strings() {
        assert_eq!(s(|o| string(o, b"a \"b\" \\", ST)), r#""a \"b\" \\""#);
        assert_eq!(s(|o| string(o, b"a\r\nb", ST)), "{4}\r\na\r\nb");
        assert_eq!(s(|o| string(o, "é".as_bytes(), ST)), "{2}\r\né");
        assert_eq!(
            s(|o| string(o, &[b'x'; 17], ST)),
            format!("{{17}}\r\n{}", "x".repeat(17))
        );
        assert_eq!(s(|o| nstring(o, None, ST)), "NIL");
        assert_eq!(
            s(|o| mailbox(o, b"INBOX", MailboxQuoting::WhenNeeded, ST)),
            "INBOX"
        );
        assert_eq!(
            s(|o| mailbox(o, b"INBOX", MailboxQuoting::Always, ST)),
            "\"INBOX\""
        );
        assert_eq!(
            s(|o| mailbox(o, b"Sent Items", MailboxQuoting::WhenNeeded, ST)),
            "\"Sent Items\""
        );
        assert_eq!(
            s(|o| mailbox(o, b"nil", MailboxQuoting::WhenNeeded, ST)),
            "\"nil\""
        );
    }

    #[test]
    fn dates() {
        let d = MailDate {
            unix: 1_783_993_465,
            offset_minutes: -420,
        };
        assert_eq!(date_time(d, DayPadding::Zero), "13-Jul-2026 18:44:25 -0700");
        let d = MailDate {
            unix: 1_783_382_400,
            offset_minutes: 0,
        };
        assert_eq!(
            date_time(d, DayPadding::Space),
            " 7-Jul-2026 00:00:00 +0000"
        );
    }
}
