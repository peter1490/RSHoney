//! LDIF content records (RFC 2849) into a [`MemDirectoryBuilder`].
//!
//! Supported: `version:`, comments, folded lines, `attr: value`, `attr:: base64`. Change
//! records and `attr:< URL` values are refused: the loader never opens files or URLs.
//!
//! Honeytoken markers use pseudo-attributes that are not stored:
//! `x-rsh-honeytoken: <id>` marks the entry, `x-rsh-honeytoken;<attr>: <id>` marks every
//! value of `<attr>`.

use base64::Engine as _;

use crate::store::{MemDirectoryBuilder, StoreError, Value};

const TOKEN_ATTR: &str = "x-rsh-honeytoken";
/// Longest unfolded LDIF line accepted.
pub const MAX_LINE: usize = 1024 * 1024;

fn err(line: usize, reason: impl Into<String>) -> StoreError {
    StoreError::Ldif {
        line,
        reason: reason.into(),
    }
}

/// Unfolds lines; returns (first physical line number, logical line).
fn logical_lines(text: &str) -> Result<Vec<(usize, String)>, StoreError> {
    let mut out: Vec<(usize, String)> = Vec::new();
    for (i, raw) in text.split('\n').enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(cont) = line.strip_prefix(' ') {
            match out.last_mut() {
                Some((_, prev)) if !prev.is_empty() => {
                    if prev.len() + cont.len() > MAX_LINE {
                        return Err(err(i + 1, "line too long"));
                    }
                    prev.push_str(cont);
                }
                _ => return Err(err(i + 1, "continuation without a line")),
            }
            continue;
        }
        out.push((i + 1, line.to_owned()));
    }
    Ok(out)
}

struct Record {
    line: usize,
    dn: String,
    attrs: Vec<(String, Vec<Value>)>,
    entry_token: Option<String>,
    value_tokens: Vec<(String, String)>,
}

/// Parses LDIF and adds every record to `b`, in order.
pub fn load_into(b: &mut MemDirectoryBuilder, text: &str) -> Result<(), StoreError> {
    let mut records: Vec<Record> = Vec::new();
    let mut cur: Option<Record> = None;
    for (line_no, line) in logical_lines(text)? {
        if line.is_empty() {
            if let Some(r) = cur.take() {
                records.push(r);
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let (name, value) = parse_line(line_no, &line)?;
        let lname = name.to_ascii_lowercase();
        match &mut cur {
            None => {
                if lname == "version" {
                    continue;
                }
                if lname != "dn" {
                    return Err(err(line_no, "record does not start with dn:"));
                }
                let dn = String::from_utf8(value).map_err(|_| err(line_no, "DN is not UTF-8"))?;
                cur = Some(Record {
                    line: line_no,
                    dn,
                    attrs: Vec::new(),
                    entry_token: None,
                    value_tokens: Vec::new(),
                });
            }
            Some(r) => {
                if lname == "changetype" || lname == "control" {
                    return Err(err(line_no, "change records are not supported"));
                }
                if lname == "dn" {
                    return Err(err(line_no, "dn: inside a record"));
                }
                let token_text = || {
                    String::from_utf8(value.clone()).map_err(|_| err(line_no, "token id not UTF-8"))
                };
                if lname == TOKEN_ATTR {
                    r.entry_token = Some(token_text()?);
                    continue;
                }
                if let Some(target) = lname.strip_prefix("x-rsh-honeytoken;") {
                    r.value_tokens.push((target.to_owned(), token_text()?));
                    continue;
                }
                match r
                    .attrs
                    .iter_mut()
                    .find(|(n, _)| n.eq_ignore_ascii_case(&name))
                {
                    Some((_, vals)) => vals.push(Value::new(value)),
                    None => r.attrs.push((name, vec![Value::new(value)])),
                }
            }
        }
    }
    if let Some(r) = cur.take() {
        records.push(r);
    }
    for r in records {
        b.add_entry(&r.dn, r.attrs, r.entry_token)
            .map_err(|e| err(r.line, e.to_string()))?;
        for (attr, token) in r.value_tokens {
            b.mark_value_token(&r.dn, &attr, None, &token)
                .map_err(|e| err(r.line, e.to_string()))?;
        }
    }
    Ok(())
}

fn parse_line(line_no: usize, line: &str) -> Result<(String, Vec<u8>), StoreError> {
    let colon = line.find(':').ok_or_else(|| err(line_no, "missing ':'"))?;
    let name = line.get(..colon).unwrap_or_default().to_owned();
    if name.is_empty() {
        return Err(err(line_no, "empty attribute name"));
    }
    let rest = line.get(colon + 1..).unwrap_or_default();
    if let Some(b64) = rest.strip_prefix(':') {
        let v = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|e| err(line_no, format!("base64: {e}")))?;
        return Ok((name, v));
    }
    if rest.starts_with('<') {
        return Err(err(line_no, "URL values are refused"));
    }
    Ok((name, rest.trim_start_matches(' ').as_bytes().to_vec()))
}
