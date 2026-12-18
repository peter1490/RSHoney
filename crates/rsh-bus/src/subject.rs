//! Validation and matching of subjects, names and key-value keys.
//!
//! The rules are the intersection of what NATS accepts and what is safe to log and store:
//! printable ASCII only, dot-separated non-empty tokens, wildcards (`*` for one token, `>` for
//! one or more trailing tokens) only in patterns. Both implementations of the bus apply the
//! same rules so that a message refused by one is refused by the other.

use crate::error::BusError;

/// Longest subject or pattern accepted, in bytes.
pub const MAX_SUBJECT_LEN: usize = 1024;
/// Longest stream, consumer or bucket name accepted, in bytes.
pub const MAX_NAME_LEN: usize = 64;
/// Longest key-value key accepted, in bytes.
pub const MAX_KEY_LEN: usize = 1024;

fn is_subject_byte(b: u8) -> bool {
    // Printable ASCII without space; '.' is the separator and is handled by the caller.
    (0x21..=0x7e).contains(&b)
}

fn check_tokens(s: &str, allow_wildcards: bool) -> Result<(), BusError> {
    let bad = || BusError::InvalidSubject(truncate_for_error(s));
    if s.is_empty() || s.len() > MAX_SUBJECT_LEN {
        return Err(bad());
    }
    let mut tokens = s.split('.').peekable();
    while let Some(tok) = tokens.next() {
        if tok.is_empty() || !tok.bytes().all(is_subject_byte) {
            return Err(bad());
        }
        let is_last = tokens.peek().is_none();
        match tok {
            "*" if allow_wildcards => {}
            ">" if allow_wildcards && is_last => {}
            _ if tok.contains('*') || tok.contains('>') => return Err(bad()),
            _ => {}
        }
    }
    Ok(())
}

/// Validates a concrete subject a message can be published to (no wildcards).
pub fn validate_subject(s: &str) -> Result<(), BusError> {
    check_tokens(s, false)
}

/// Validates a subject pattern (wildcards allowed) used by streams and consumer filters.
pub fn validate_pattern(s: &str) -> Result<(), BusError> {
    check_tokens(s, true)
}

/// Validates a stream, consumer or bucket name: `[A-Za-z0-9_-]{1,64}`.
pub fn validate_name(s: &str) -> Result<(), BusError> {
    let ok = !s.is_empty()
        && s.len() <= MAX_NAME_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(BusError::InvalidName(truncate_for_error(s)))
    }
}

fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'/' | b'_' | b'=' | b'.')
}

/// Validates a key-value key: `[-/_=.A-Za-z0-9]+`, no empty dot-separated token.
pub fn validate_key(s: &str) -> Result<(), BusError> {
    let ok = !s.is_empty()
        && s.len() <= MAX_KEY_LEN
        && s.bytes().all(is_key_byte)
        && s.split('.').all(|t| !t.is_empty());
    if ok {
        Ok(())
    } else {
        Err(BusError::InvalidKey(truncate_for_error(s)))
    }
}

/// Validates a key-value watch pattern: a key whose tokens may be `*`, and whose last token may
/// be `>`.
pub fn validate_key_pattern(s: &str) -> Result<(), BusError> {
    let bad = || BusError::InvalidKey(truncate_for_error(s));
    if s.is_empty() || s.len() > MAX_KEY_LEN {
        return Err(bad());
    }
    let mut tokens = s.split('.').peekable();
    while let Some(tok) = tokens.next() {
        let is_last = tokens.peek().is_none();
        match tok {
            "*" => {}
            ">" if is_last => {}
            _ if !tok.is_empty() && tok.bytes().all(is_key_byte) => {}
            _ => return Err(bad()),
        }
    }
    Ok(())
}

/// Whether `subject` matches `pattern` (`*` = exactly one token, `>` = one or more tokens).
pub fn subject_matches(pattern: &str, subject: &str) -> bool {
    let mut p = pattern.split('.');
    let mut s = subject.split('.');
    loop {
        match (p.next(), s.next()) {
            (None, None) => return true,
            (Some(">"), Some(_)) => return true,
            (Some("*"), Some(_)) => {}
            (Some(a), Some(b)) if a == b => {}
            _ => return false,
        }
    }
}

/// Whether some concrete subject matches both patterns.
pub fn patterns_overlap(a: &str, b: &str) -> bool {
    let mut x = a.split('.');
    let mut y = b.split('.');
    loop {
        match (x.next(), y.next()) {
            (None, None) => return true,
            (Some(">"), Some(_)) | (Some(_), Some(">")) => return true,
            (Some(p), Some(q)) if p == "*" || q == "*" || p == q => {}
            _ => return false,
        }
    }
}

/// Shortens attacker- or operator-supplied text before it is echoed in an error.
pub(crate) fn truncate_for_error(s: &str) -> String {
    const MAX: usize = 128;
    if s.len() <= MAX {
        return s.to_owned();
    }
    let mut end = MAX;
    while !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let mut out = s.get(..end).unwrap_or_default().to_owned();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subjects() {
        assert!(validate_subject("rsh.events.http").is_ok());
        assert!(validate_subject("rsh..x").is_err());
        assert!(validate_subject("rsh.*").is_err());
        assert!(validate_subject("rsh.a b").is_err());
        assert!(validate_subject("").is_err());
        assert!(validate_pattern("rsh.*.x").is_ok());
        assert!(validate_pattern("rsh.>").is_ok());
        assert!(validate_pattern("rsh.>.x").is_err());
        assert!(validate_pattern("rsh.a*").is_err());
    }

    #[test]
    fn matching() {
        assert!(subject_matches("a.*.c", "a.b.c"));
        assert!(!subject_matches("a.*.c", "a.b.d"));
        assert!(subject_matches("a.>", "a.b.c"));
        assert!(!subject_matches("a.>", "a"));
        assert!(subject_matches("a.b", "a.b"));
        assert!(!subject_matches("a.b", "a.b.c"));
    }

    #[test]
    fn overlap() {
        assert!(patterns_overlap(">", "a.b"));
        assert!(patterns_overlap("a.*", "*.b"));
        assert!(!patterns_overlap("a.>", "a"));
        assert!(!patterns_overlap("a.b", "a.c"));
        assert!(patterns_overlap("a.>", "a.b.c"));
    }

    #[test]
    fn names_and_keys() {
        assert!(validate_name("RSH_EVENTS-1").is_ok());
        assert!(validate_name("a.b").is_err());
        assert!(validate_key("actor.1234/state=x").is_ok());
        assert!(validate_key(".a").is_err());
        assert!(validate_key("a.").is_err());
        assert!(validate_key("a*").is_err());
        assert!(validate_key_pattern("actor.*").is_ok());
        assert!(validate_key_pattern("actor.>").is_ok());
        assert!(validate_key_pattern("actor.>.x").is_err());
    }

    #[test]
    fn truncation_is_char_safe() {
        let s = "é".repeat(200);
        let t = truncate_for_error(&s);
        assert!(t.len() <= 132);
    }
}
