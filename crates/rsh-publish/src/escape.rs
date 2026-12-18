//! Escaping of attacker-controlled strings for every output format.
//!
//! Each function is total (never panics) and produces output that cannot break out of its
//! context: no raw control characters, no injected lines, no formula cells, no unbalanced quotes,
//! no chat mentions. Truncation is explicit: a value cut to a limit ends with a visible marker.
//!
//! | Context | Function |
//! |---|---|
//! | Human-readable text (logs, plain messages) | [`visible`] |
//! | Raw bytes, lossless | [`lossless_bytes`] |
//! | CSV cell | [`csv_cell`] |
//! | Syslog header field, SD-NAME, PARAM-VALUE, MSG | [`syslog_header`], [`syslog_sd_name_valid`], [`syslog_param_value`], [`syslog_msg`] |
//! | CEF header field, extension key and value | [`cef_header`], [`cef_ext_key_valid`], [`cef_ext_value`] |
//! | STIX patterning string literal | [`stix_string`] |
//! | Markdown chat, Slack-style markup, HTML | [`markdown`], [`slack`], [`html`] |
//! | Defanged URL, domain, address | [`defang_url`], [`defang_domain`], [`defang_ip`] |
//! | JSON text safe for embedding in scripts and line-oriented tools | [`json_line_safe`] |

use std::borrow::Cow;
use std::fmt::Write as _;

/// Marker appended to a truncated value.
pub const TRUNCATION_MARKER: &str = "…[truncated]";

/// Whether `c` must never appear raw in human-facing output: C0 and C1 controls, DEL, line and
/// paragraph separators, bidirectional formatting characters (Trojan Source), byte-order mark.
pub fn is_dangerous_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Cuts `s` to at most `max_bytes` bytes on a character boundary, ending with
/// [`TRUNCATION_MARKER`] when anything was removed (the marker counts towards the limit; when the
/// limit is smaller than the marker, the value is cut without it).
pub fn truncate(s: &str, max_bytes: usize) -> Cow<'_, str> {
    if s.len() <= max_bytes {
        return Cow::Borrowed(s);
    }
    let (budget, marker) = if max_bytes >= TRUNCATION_MARKER.len() {
        (
            max_bytes.saturating_sub(TRUNCATION_MARKER.len()),
            TRUNCATION_MARKER,
        )
    } else {
        (max_bytes, "")
    };
    let mut end = budget.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let mut out = String::with_capacity(end.saturating_add(marker.len()));
    out.push_str(s.get(..end).unwrap_or(""));
    out.push_str(marker);
    Cow::Owned(out)
}

fn push_escaped_char(out: &mut String, c: char) {
    let _ = write!(out, "\\u{{{:04X}}}", u32::from(c));
}

/// Human-readable text: dangerous characters become `\u{XXXX}`; the result is cut to
/// `max_bytes` with a visible marker.
pub fn visible(s: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_bytes));
    for c in s.chars() {
        if is_dangerous_char(c) {
            push_escaped_char(&mut out, c);
        } else {
            out.push(c);
        }
        if out.len() > max_bytes {
            break;
        }
    }
    truncate(&out, max_bytes).into_owned()
}

/// Lossless text form of arbitrary bytes: valid UTF-8 is kept, a backslash becomes `\\`,
/// control bytes and invalid bytes become `\xNN`, other dangerous characters `\u{XXXX}`. Two
/// different inputs never produce the same output.
pub fn lossless_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == '\\' {
                out.push_str("\\\\");
            } else if (c as u32) < 0x80 && c.is_control() {
                let _ = write!(out, "\\x{:02X}", c as u32);
            } else if is_dangerous_char(c) {
                push_escaped_char(&mut out, c);
            } else {
                out.push(c);
            }
        }
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02X}");
        }
    }
    out
}

/// Characters that make a spreadsheet treat a cell as a formula when they come first.
const FORMULA_TRIGGERS: &[char] = &[
    '=', '+', '-', '@', '\t', '\r', '\u{FF1D}', '\u{FF0B}', '\u{FF0D}', '\u{FF20}',
];

/// One CSV cell, always quoted (RFC 4180): embedded quotes doubled, dangerous characters made
/// visible (so a cell never spans lines), and — when `formula_guard` is set — a leading `'`
/// before a formula trigger (`=`, `+`, `-`, `@`, tab, carriage return and their full-width forms).
pub fn csv_cell(s: &str, formula_guard: bool, max_bytes: usize) -> String {
    let mut v = visible(s, max_bytes);
    if formula_guard
        && v.chars()
            .next()
            .is_some_and(|c| FORMULA_TRIGGERS.contains(&c))
    {
        v.insert(0, '\'');
        if v.len() > max_bytes {
            v = truncate(&v, max_bytes).into_owned();
        }
    }
    let mut out = String::with_capacity(v.len().saturating_add(2));
    out.push('"');
    for c in v.chars() {
        if c == '"' {
            out.push_str("\"\"");
        } else {
            out.push(c);
        }
    }
    out.push('"');
    out
}

/// A syslog header field (HOSTNAME, APP-NAME, PROCID, MSGID): printable US-ASCII only (other
/// characters become `_`), at most `max_len` characters, and the NILVALUE `-` when empty.
pub fn syslog_header(s: &str, max_len: usize) -> String {
    let mut out: String = s
        .chars()
        .take(max_len)
        .map(|c| if ('!'..='~').contains(&c) { c } else { '_' })
        .collect();
    if out.is_empty() {
        out.push('-');
    }
    out
}

/// Whether `s` is a valid SD-ID or PARAM-NAME: 1–32 printable US-ASCII characters except `=`,
/// space, `]` and `"`.
pub fn syslog_sd_name_valid(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| (33..=126).contains(&b) && !matches!(b, b'=' | b']' | b'"'))
}

/// A PARAM-VALUE: `\`, `"` and `]` escaped with a backslash (RFC 5424 §6.3.3), dangerous
/// characters made visible, cut to `max_bytes`.
pub fn syslog_param_value(s: &str, max_bytes: usize) -> String {
    let v = visible(s, max_bytes);
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        if matches!(c, '\\' | '"' | ']') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A syslog MSG: no raw control characters or line breaks.
pub fn syslog_msg(s: &str, max_bytes: usize) -> String {
    visible(s, max_bytes)
}

/// A CEF header field: `\` and `|` escaped, line breaks and controls replaced by a space.
pub fn cef_header(s: &str, max_bytes: usize) -> String {
    let t = truncate(s, max_bytes);
    let mut out = String::with_capacity(t.len());
    for c in t.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            c if is_dangerous_char(c) => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Whether `k` is a valid CEF extension key (ASCII letters, digits, underscore; 1–63).
pub fn cef_ext_key_valid(k: &str) -> bool {
    !k.is_empty() && k.len() <= 63 && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A CEF extension value: `\` and `=` escaped, CR and LF written as `\r` and `\n`, other
/// controls replaced by a space.
pub fn cef_ext_value(s: &str, max_bytes: usize) -> String {
    let t = truncate(s, max_bytes);
    let mut out = String::with_capacity(t.len());
    for c in t.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if is_dangerous_char(c) => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// A STIX patterning string literal, quotes included: `'` and `\` escaped with a backslash.
pub fn stix_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('\'');
    for c in s.chars() {
        if c == '\'' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('\'');
    out
}

/// Breaks `@name` mentions (`@everyone`, `@here`, `@channel`, `@user`) by inserting a zero-width
/// space after every `@`.
fn push_mention_safe(out: &mut String, c: char) {
    out.push(c);
    if c == '@' {
        out.push('\u{200B}');
    }
}

/// Markdown chat text: Markdown punctuation escaped with a backslash, mentions broken,
/// dangerous characters made visible, cut to `max_bytes` before escaping.
pub fn markdown(s: &str, max_bytes: usize) -> String {
    let v = visible(s, max_bytes);
    let mut out = String::with_capacity(v.len().saturating_mul(2));
    for c in v.chars() {
        if matches!(
            c,
            '\\' | '`'
                | '*'
                | '_'
                | '{'
                | '}'
                | '['
                | ']'
                | '<'
                | '>'
                | '('
                | ')'
                | '#'
                | '+'
                | '-'
                | '.'
                | '!'
                | '|'
                | '~'
        ) {
            out.push('\\');
        }
        push_mention_safe(&mut out, c);
    }
    out
}

/// Slack-style markup (`<...>` links and mentions, `&` entities): `&`, `<`, `>` encoded,
/// backticks neutralised, mentions broken, dangerous characters made visible.
pub fn slack(s: &str, max_bytes: usize) -> String {
    let v = visible(s, max_bytes);
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '`' => out.push('\u{02CB}'),
            c => push_mention_safe(&mut out, c),
        }
    }
    out
}

/// HTML text or attribute value: `&`, `<`, `>`, `"`, `'` encoded, mentions broken, dangerous
/// characters made visible.
pub fn html(s: &str, max_bytes: usize) -> String {
    let v = visible(s, max_bytes);
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => push_mention_safe(&mut out, c),
        }
    }
    out
}

/// `evil.example.net` → `evil[.]example[.]net`.
pub fn defang_domain(s: &str) -> String {
    s.replace('.', "[.]")
}

/// `198.18.0.5` → `198[.]18[.]0[.]5`; IPv6 colons become `[:]`.
pub fn defang_ip(s: &str) -> String {
    s.replace('.', "[.]").replace(':', "[:]")
}

/// `http://evil.example.net/x` → `hxxp://evil[.]example[.]net/x`. Only the scheme and the
/// authority are changed, so the path stays readable; the result does not auto-link.
pub fn defang_url(s: &str) -> String {
    let (scheme, rest) = match s.split_once("://") {
        Some((scheme, rest)) => (Some(scheme), rest),
        None => (None, s),
    };
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(split);
    let mut out = String::with_capacity(s.len().saturating_add(16));
    if let Some(scheme) = scheme {
        let lower = scheme.to_ascii_lowercase();
        let defanged = match lower.as_str() {
            "http" => "hxxp".to_owned(),
            "https" => "hxxps".to_owned(),
            "ftp" => "fxp".to_owned(),
            other => other.replace('t', "x"),
        };
        out.push_str(&defanged);
        out.push_str("://");
    }
    out.push_str(&authority.replace('.', "[.]"));
    out.push_str(tail);
    out
}

/// JSON text with every dangerous character escaped as `\uXXXX`. serde_json escapes only
/// C0 controls, `"` and `\\`; DEL, C1 controls, line and paragraph separators and
/// bidirectional formatting characters would otherwise reach the consumer raw. Only valid on
/// JSON produced by serde_json, where these characters can only occur inside strings.
pub fn json_line_safe(json: String) -> String {
    if !json.chars().any(is_dangerous_char) {
        return json;
    }
    let mut out = String::with_capacity(json.len().saturating_add(16));
    for c in json.chars() {
        if is_dangerous_char(c) {
            let _ = write!(out, "\\u{:04x}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_is_explicit_and_bounded() {
        assert_eq!(truncate("short", 10), "short");
        let t = truncate("abcdefghijklmnopqrstuvwxyz", 20);
        assert!(t.ends_with(TRUNCATION_MARKER));
        assert!(t.len() <= 20);
        // Never splits a character.
        let t = truncate("ééééééééééééééééé", 15);
        assert!(t.len() <= 15);
        assert_eq!(truncate("abc", 2), "ab");
    }

    #[test]
    fn visible_neutralises_controls_and_bidi() {
        assert_eq!(
            visible("a\nb\r\u{1b}[31m", 100),
            "a\\u{000A}b\\u{000D}\\u{001B}[31m"
        );
        assert_eq!(visible("x\u{202E}y", 100), "x\\u{202E}y");
        assert_eq!(visible("caf\u{e9}", 100), "café");
    }

    #[test]
    fn lossless_is_injective_on_examples() {
        assert_eq!(lossless_bytes(b"a\\b"), "a\\\\b");
        assert_eq!(lossless_bytes(b"\xff\x00ok"), "\\xFF\\x00ok");
        assert_ne!(lossless_bytes(b"\\xFF"), lossless_bytes(b"\xff"));
    }

    #[test]
    fn csv_formula_and_quotes() {
        assert_eq!(
            csv_cell("=HYPERLINK(\"x\")", true, 100),
            "\"'=HYPERLINK(\"\"x\"\")\""
        );
        assert_eq!(csv_cell("@SUM(A1)", true, 100), "\"'@SUM(A1)\"");
        assert_eq!(csv_cell("-2+3", true, 100), "\"'-2+3\"");
        assert_eq!(csv_cell("＝1", true, 100), "\"'＝1\"");
        assert_eq!(csv_cell("=1", false, 100), "\"=1\"");
        assert_eq!(csv_cell("a\r\nb", true, 100), "\"a\\u{000D}\\u{000A}b\"");
        // A leading tab is made visible, and the guard still sees the escape.
        assert!(!csv_cell("\t=1", true, 100).contains('\t'));
    }

    #[test]
    fn syslog_escapes() {
        assert_eq!(syslog_param_value("a\"b]c\\d", 100), "a\\\"b\\]c\\\\d");
        assert_eq!(syslog_param_value("x\ny", 100), "x\\\\u{000A}y");
        assert_eq!(syslog_header("my host", 48), "my_host");
        assert_eq!(syslog_header("", 48), "-");
        assert!(syslog_sd_name_valid("rsh@32473"));
        assert!(!syslog_sd_name_valid("a=b"));
        assert!(!syslog_sd_name_valid("a b"));
    }

    #[test]
    fn cef_escapes() {
        assert_eq!(cef_header("a|b\\c\nd", 100), "a\\|b\\\\c d");
        assert_eq!(cef_ext_value("k=v\\x\r\n", 100), "k\\=v\\\\x\\r\\n");
        assert!(cef_ext_key_valid("src"));
        assert!(!cef_ext_key_valid("a b"));
    }

    #[test]
    fn stix_quoting() {
        assert_eq!(stix_string("it's a \\ test"), "'it\\'s a \\\\ test'");
    }

    #[test]
    fn chat_escapes() {
        assert_eq!(
            markdown("*bold* @everyone", 100),
            "\\*bold\\* @\u{200B}everyone"
        );
        assert_eq!(
            slack("<!channel> & <@U1>", 100),
            "&lt;!channel&gt; &amp; &lt;@\u{200B}U1&gt;"
        );
        assert_eq!(html("<script>'\"", 100), "&lt;script&gt;&#39;&quot;");
    }

    #[test]
    fn defanging() {
        assert_eq!(
            defang_url("http://evil.example.net/a.b?c.d"),
            "hxxp://evil[.]example[.]net/a.b?c.d"
        );
        assert_eq!(
            defang_url("HTTPS://1.2.3.4:8443/"),
            "hxxps://1[.]2[.]3[.]4:8443/"
        );
        assert_eq!(defang_domain("a.b"), "a[.]b");
        assert_eq!(defang_ip("2001:2::1"), "2001[:]2[:][:]1");
    }

    #[test]
    fn json_line_separators() {
        let s = serde_json::to_string("a\u{2028}b\u{85}c\u{202e}").unwrap();
        let safe = json_line_safe(s);
        assert_eq!(safe, "\"a\\u2028b\\u0085c\\u202e\"");
        let back: String = serde_json::from_str(&safe).unwrap();
        assert_eq!(back, "a\u{2028}b\u{85}c\u{202e}");
    }
}
