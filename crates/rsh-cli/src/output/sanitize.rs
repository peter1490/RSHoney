//! Terminal-safe text: every string from the API may be attacker-controlled (payloads, user
//! agents, file names), so text written for a person (tables, messages on stderr) is escaped.
//!
//! Escaped as `\u{XXXX}`: C0 controls (ESC among them), DEL, C1 controls (the 8-bit CSI and OSC
//! introducers among them), bidirectional controls, line and paragraph separators and invisible
//! format characters. A backslash becomes `\\`, so an escape in the output is never ambiguous with
//! text that looked like one. With ESC and the C1 introducers gone, no CSI, OSC or other terminal
//! escape sequence can form.

/// Whether `c` must not reach a terminal as itself.
pub fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            // Arabic letter mark; soft hyphen (invisible).
            '\u{061C}' | '\u{00AD}'
            // Zero-width space and joiners, LRM, RLM.
            | '\u{200B}'..='\u{200F}'
            // Line and paragraph separators, LRE, RLE, PDF, LRO, RLO.
            | '\u{2028}'..='\u{202E}'
            // Word joiner, invisible operators, LRI, RLI, FSI, PDI, deprecated format controls.
            | '\u{2060}'..='\u{206F}'
            // Byte order mark, interlinear annotation controls.
            | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}'
            // Tag characters (invisible).
            | '\u{E0000}'..='\u{E007F}'
        )
}

/// `s` with every unsafe character escaped (see the module documentation).
pub fn sanitize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    push_sanitized(&mut out, s);
    out
}

/// Appends `s` to `out`, escaped.
pub fn push_sanitized(out: &mut String, s: &str) {
    for c in s.chars() {
        if c == '\\' {
            out.push_str("\\\\");
        } else if is_unsafe_char(c) {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
}

/// `s` escaped and cut to at most `max` characters (an ellipsis marks the cut).
pub fn sanitize_clip(s: &str, max: usize) -> String {
    let clean = sanitize(s);
    clip_chars(&clean, max)
}

/// `s` cut to at most `max` characters, with `…` as the last one when cut.
pub fn clip_chars(s: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_terminal_sequences() {
        let s = "a\u{1b}[31mred\u{1b}]0;title\u{7}\u{9b}2J\u{202e}txt.exe\r\n\\";
        let out = sanitize(s);
        assert!(!out.chars().any(is_unsafe_char));
        assert_eq!(
            out,
            "a\\u{1b}[31mred\\u{1b}]0;title\\u{7}\\u{9b}2J\\u{202e}txt.exe\\u{d}\\u{a}\\\\"
        );
    }

    #[test]
    fn keeps_ordinary_text() {
        assert_eq!(sanitize("décor 東京 ok"), "décor 東京 ok");
    }

    #[test]
    fn clips_on_characters() {
        assert_eq!(clip_chars("abcdef", 4), "abc…");
        assert_eq!(clip_chars("東京東京", 3), "東京…");
        assert_eq!(clip_chars("ab", 4), "ab");
        assert_eq!(clip_chars("ab", 0), "");
    }
}
