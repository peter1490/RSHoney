//! Bounded text for events. Every service caps what it copies from the wire into an event;
//! the caps differ per protocol family (the length of what is worth keeping), so they are
//! parameters here and constants of each service.

use serde_json::Value;

/// The usual cap of text copied from client input into an event field, in characters (mail,
/// directory, key-value and SQL Server services; SMB keeps less, the SQL services more).
pub const EVENT_TEXT: usize = 2048;
/// The usual cap of list items (attributes, targets, parameters) copied into an event.
pub const EVENT_ITEMS: usize = 64;

/// At most [`EVENT_TEXT`] characters of `s`.
pub fn capped(s: &str) -> String {
    cap(s, EVENT_TEXT)
}

/// Bytes as text (non-UTF-8 replaced), at most [`EVENT_TEXT`] characters.
pub fn lossy_capped(b: &[u8]) -> String {
    lossy(b, EVENT_TEXT)
}

/// The JSON of an engine value for an event, or `{"omitted_bytes": n}` when its encoding
/// is longer than `max` bytes (engine values carry attacker-sized lists and byte arrays).
pub fn bounded_json<T: serde::Serialize>(v: &T, max: usize) -> Value {
    match serde_json::to_string(v) {
        Ok(text) if text.len() <= max => serde_json::from_str(&text).unwrap_or(Value::Null),
        Ok(text) => serde_json::json!({ "omitted_bytes": text.len() }),
        Err(_) => Value::Null,
    }
}

/// At most `max` characters of `s`, for an event, a label or a log line. A persona password
/// lying across the cut is replaced whole ([`super::redact::cut_chars`]).
pub fn cap(s: &str, max: usize) -> String {
    super::redact::cut_chars(s, max)
}

/// At most `max` characters of `s` as they are, for text that goes back to the client: its
/// bytes must not depend on what the persona's passwords are.
pub fn wire_cap(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// At most `max` characters of `s`, control characters replaced by U+FFFD (protocols whose
/// names may carry them: SMB paths, RDP cookies).
pub fn cap_clean(s: &str, max: usize) -> String {
    cap(s, max)
        .chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// Bytes as text (non-UTF-8 replaced), at most `max` characters. At most `4 × max` bytes
/// (and a password's length more) are decoded, so the work is bounded whatever the input.
pub fn lossy(b: &[u8], max: usize) -> String {
    let end = b.len().min(max.saturating_mul(4).saturating_add(256));
    cap(
        &String::from_utf8_lossy(b.get(..end).unwrap_or_default()),
        max,
    )
}

/// The first `max` bytes of `b` in lower-case hexadecimal, persona passwords replaced first
/// ([`super::redact::cut_hex`]).
pub fn hex_capped(b: &[u8], max: usize) -> String {
    super::redact::cut_hex(b, max)
}

/// A `usize` as `u64` (saturating).
pub fn as_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The snake-case label of a serde unit enum value, or of the first of the `tags` fields of a
/// tagged one (`reason`, `kind`…); `unknown` otherwise.
pub fn label<T: serde::Serialize>(v: &T, tags: &[&str]) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        Ok(Value::Object(m)) => tags
            .iter()
            .find_map(|t| m.get(*t).and_then(Value::as_str))
            .unwrap_or("unknown")
            .to_owned(),
        _ => "unknown".to_owned(),
    }
}

/// The label of an engine value: a unit variant's name, else the `reason`, `kind` or
/// `event` tag of a tagged one, else the single key of an externally tagged one.
pub fn label_any<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        Ok(Value::Object(m)) => ["reason", "kind", "event"]
            .iter()
            .find_map(|t| m.get(*t).and_then(Value::as_str))
            .map(str::to_owned)
            .or_else(|| m.keys().next().cloned())
            .unwrap_or_else(|| "unknown".to_owned()),
        _ => "unknown".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_helpers_are_bounded() {
        let long = "é".repeat(64);
        assert_eq!(cap(&long, 10).chars().count(), 10);
        assert_eq!(lossy(long.as_bytes(), 16).chars().count(), 16);
        assert_eq!(lossy(b"a\xffb", 16), "a\u{fffd}b");
        assert_eq!(cap_clean("a\r\nb", 16), "a\u{fffd}\u{fffd}b");
        assert_eq!(hex_capped(&[1, 2, 3], 2), "0102");
        assert_eq!(hex_capped(&[], 2), "");
        assert_eq!(as_u64(3), 3);
    }

    #[test]
    fn labels_of_tagged_and_unit_values() {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "snake_case")]
        enum Unit {
            ClientClosed,
        }
        #[derive(serde::Serialize)]
        #[serde(tag = "kind", rename_all = "snake_case")]
        enum Tagged {
            Timeout { state: String },
        }
        assert_eq!(label(&Unit::ClientClosed, &["reason"]), "client_closed");
        let t = Tagged::Timeout { state: "x".into() };
        assert_eq!(label(&t, &["reason", "kind"]), "timeout");
        assert_eq!(label(&t, &["reason"]), "unknown");
    }

    proptest::proptest! {
        #[test]
        fn lossy_never_panics(b in proptest::collection::vec(proptest::num::u8::ANY, 0..512), max in 0usize..64) {
            let s = lossy(&b, max);
            proptest::prop_assert!(s.chars().count() <= max);
            let _ = hex_capped(&b, max);
        }
    }
}
