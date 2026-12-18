//! Edits to the head of a planned response ([`HeaderEdit`]), for policy rules that change an
//! answer the handler planned (the last exchange `max_requests` allows).
//!
//! Edits keep everything they do not touch byte for byte: the status line, other fields,
//! the casing of edited names, separators and line terminators.

use crate::plan::{HeaderSpec, Payload, Segment};
use crate::policy::HeaderEdit;
use crate::raw::RawBytes;

/// Largest raw head the edits look for (bytes of the payload scanned for its empty line).
const MAX_EDIT_HEAD: usize = 64 * 1024;

/// `payload` with `edits` applied to its head, in order.
///
/// A `Message` is edited field by field. Raw segments are edited between the start of the
/// payload and its first empty line; when that head spans several segments they are merged
/// into one write carrying their summed delays, so the head is written at once. A raw payload
/// without an empty line in its first 64 KiB is left unchanged.
pub fn edit_response_head(payload: &Payload, edits: &[HeaderEdit]) -> Payload {
    if edits.is_empty() {
        return payload.clone();
    }
    match payload {
        Payload::None => Payload::None,
        Payload::Message(m) => {
            let mut m = m.clone();
            for e in edits {
                edit_specs(&mut m.headers, e);
            }
            Payload::Message(m)
        }
        Payload::Raw { segments } => Payload::Raw {
            segments: edit_segments(segments, edits),
        },
    }
}

fn same_name(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// The field name of a raw header line (`None` for a line without a colon or a continuation).
fn raw_line_name(line: &[u8]) -> Option<&[u8]> {
    if line.first().is_some_and(|&b| b == b' ' || b == b'\t') {
        return None;
    }
    let colon = line.iter().position(|&b| b == b':')?;
    let name = line.get(..colon)?;
    let end = name
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map_or(0, |p| p.saturating_add(1));
    name.get(..end)
}

/// The terminator of a line (`\r\n`, `\n` or nothing).
fn terminator(line: &[u8]) -> &[u8] {
    if line.ends_with(b"\r\n") {
        b"\r\n"
    } else if line.ends_with(b"\n") {
        b"\n"
    } else {
        b""
    }
}

/// `line` with its value replaced, keeping name, colon, the whitespace after the colon and
/// the terminator.
fn set_raw_value(line: &[u8], value: &[u8]) -> Vec<u8> {
    let term = terminator(line);
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return line.to_vec();
    };
    let after = colon.saturating_add(1);
    let ows = line
        .get(after..)
        .unwrap_or_default()
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count();
    let keep = after.saturating_add(ows).min(line.len());
    let mut out = Vec::with_capacity(keep.saturating_add(value.len()).saturating_add(2));
    out.extend_from_slice(line.get(..keep).unwrap_or_default());
    out.extend_from_slice(value);
    out.extend_from_slice(term);
    out
}

fn edit_specs(headers: &mut Vec<HeaderSpec>, e: &HeaderEdit) {
    match e {
        HeaderEdit::Set { name, value } => {
            let mut found = false;
            for h in headers.iter_mut() {
                match h {
                    HeaderSpec::Field { name: n, value: v } if same_name(n, name) => {
                        *v = value.clone();
                        found = true;
                    }
                    HeaderSpec::Raw { raw }
                        if raw_line_name(raw).is_some_and(|n| same_name(n, name)) =>
                    {
                        *raw = RawBytes::from(set_raw_value(raw, value));
                        found = true;
                    }
                    _ => {}
                }
            }
            if !found {
                headers.push(HeaderSpec::field(name.clone(), value.clone()));
            }
        }
        HeaderEdit::Remove { name } => headers.retain(|h| match h {
            HeaderSpec::Field { name: n, .. } => !same_name(n, name),
            HeaderSpec::Raw { raw } => !raw_line_name(raw).is_some_and(|n| same_name(n, name)),
        }),
        HeaderEdit::Add { name, value } => {
            headers.push(HeaderSpec::field(name.clone(), value.clone()));
        }
    }
}

/// End of the head (index after its empty line) in `b`.
fn head_end(b: &[u8]) -> Option<usize> {
    let mut start = 0usize;
    let mut first = true;
    while let Some(rel) = b
        .get(start..)
        .and_then(|s| s.iter().position(|&c| c == b'\n'))
    {
        let nl = start.saturating_add(rel);
        let line = b.get(start..nl).unwrap_or_default();
        let end = nl.saturating_add(1);
        if !first && (line.is_empty() || line == b"\r") {
            return Some(end);
        }
        first = false;
        start = end;
    }
    None
}

/// Splits `head` into lines, terminators included.
fn lines(head: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < head.len() {
        let rest = head.get(start..).unwrap_or_default();
        let end = rest
            .iter()
            .position(|&c| c == b'\n')
            .map_or(head.len(), |p| start.saturating_add(p).saturating_add(1));
        out.push(head.get(start..end).unwrap_or_default());
        start = end;
    }
    out
}

/// A raw head with the edits applied.
fn edit_raw_head(head: &[u8], edits: &[HeaderEdit]) -> Vec<u8> {
    let all = lines(head);
    let (Some((status, rest)), true) = (all.split_first(), all.len() >= 2) else {
        return head.to_vec();
    };
    let Some((empty, fields)) = rest.split_last() else {
        return head.to_vec();
    };
    let le = terminator(status).to_vec();
    // Each field with its continuation lines.
    let mut groups: Vec<Vec<u8>> = Vec::new();
    for l in fields {
        let continuation = l.first().is_some_and(|&b| b == b' ' || b == b'\t');
        match groups.last_mut() {
            Some(g) if continuation => g.extend_from_slice(l),
            _ => groups.push(l.to_vec()),
        }
    }
    for e in edits {
        match e {
            HeaderEdit::Set { name, value } => {
                let mut found = false;
                for g in groups.iter_mut() {
                    if raw_line_name(g).is_some_and(|n| same_name(n, name)) {
                        // The first physical line carries the name; continuation lines go.
                        let first_end = g
                            .iter()
                            .position(|&c| c == b'\n')
                            .map_or(g.len(), |p| p.saturating_add(1));
                        let first = g.get(..first_end).unwrap_or_default().to_vec();
                        *g = set_raw_value(&first, value);
                        found = true;
                    }
                }
                if !found {
                    groups.push(field_line(name, value, &le));
                }
            }
            HeaderEdit::Remove { name } => {
                groups.retain(|g| !raw_line_name(g).is_some_and(|n| same_name(n, name)));
            }
            HeaderEdit::Add { name, value } => groups.push(field_line(name, value, &le)),
        }
    }
    let mut out = Vec::with_capacity(head.len().saturating_add(64));
    out.extend_from_slice(status);
    for g in &groups {
        out.extend_from_slice(g);
    }
    out.extend_from_slice(empty);
    out
}

fn field_line(name: &[u8], value: &[u8], le: &[u8]) -> Vec<u8> {
    let mut l = Vec::with_capacity(name.len().saturating_add(value.len()).saturating_add(4));
    l.extend_from_slice(name);
    l.extend_from_slice(b": ");
    l.extend_from_slice(value);
    l.extend_from_slice(le);
    l
}

fn edit_segments(segments: &[Segment], edits: &[HeaderEdit]) -> Vec<Segment> {
    let mut joined: Vec<u8> = Vec::new();
    let mut delay = 0u64;
    let mut found: Option<(usize, usize)> = None;
    for (i, s) in segments.iter().enumerate() {
        joined.extend_from_slice(&s.bytes);
        delay = delay.saturating_add(s.delay_ms);
        if let Some(end) = head_end(&joined) {
            found = Some((i, end));
            break;
        }
        if joined.len() > MAX_EDIT_HEAD {
            break;
        }
    }
    let Some((k, end)) = found else {
        return segments.to_vec();
    };
    let head = joined.get(..end).unwrap_or_default();
    let mut first = edit_raw_head(head, edits);
    first.extend_from_slice(joined.get(end..).unwrap_or_default());
    let mut out = Vec::with_capacity(segments.len().saturating_sub(k));
    out.push(Segment {
        delay_ms: delay,
        bytes: RawBytes::from(first),
    });
    out.extend(segments.iter().skip(k.saturating_add(1)).cloned());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::Message;

    fn set(n: &'static str, v: &'static str) -> HeaderEdit {
        HeaderEdit::Set {
            name: n.into(),
            value: v.into(),
        }
    }

    #[test]
    fn raw_head_is_edited_in_place() {
        let p = Payload::Raw {
            segments: vec![
                Segment::new("HTTP/1.1 200 OK\r\nServer: x\r\nconnection:  keep-alive\r\n"),
                Segment::delayed(5, "\r\nbody"),
            ],
        };
        let out = edit_response_head(&p, &[set("Connection", "close")]);
        let Payload::Raw { segments } = out else {
            panic!("raw expected");
        };
        assert_eq!(segments.len(), 1);
        assert_eq!(segments[0].delay_ms, 5);
        assert_eq!(
            segments[0].bytes,
            "HTTP/1.1 200 OK\r\nServer: x\r\nconnection:  close\r\n\r\nbody"
        );
    }

    #[test]
    fn missing_field_is_added_and_message_edited() {
        let p = Payload::Raw {
            segments: vec![Segment::new("HTTP/1.1 200 OK\nA: 1\n\nrest")],
        };
        let out = edit_response_head(
            &p,
            &[
                set("Connection", "close"),
                HeaderEdit::Remove { name: "a".into() },
            ],
        );
        assert_eq!(
            out.to_bytes(),
            b"HTTP/1.1 200 OK\nConnection: close\n\nrest"
        );
        let m = Payload::Message(Message::new("HTTP/1.1 200 OK").header("Keep-Alive", "t=5"));
        let out = edit_response_head(
            &m,
            &[
                HeaderEdit::Remove {
                    name: "keep-alive".into(),
                },
                set("Connection", "close"),
            ],
        );
        assert_eq!(
            out.to_bytes(),
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
        );
    }
}
