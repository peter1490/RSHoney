//! Rendering of drafted rules (Sigma, Suricata, YARA) from structured fields, and the checks
//! that the rendered text is well formed.
//!
//! Every value that may come from attacker input (URLs, user agents, commands, payload bytes,
//! and the free text an analyst copies from them) reaches the output only through a
//! format-specific escaper:
//!
//! * **Sigma** (YAML): every scalar is a double-quoted YAML string in which only printable
//!   ASCII other than `"` and `\` appears literally; everything else is a `\xNN`, `\uNNNN` or
//!   `\UNNNNNNNN` escape. Sigma wildcards (`*`, `?`) and the Sigma escape character (`\`) are
//!   escaped first, so a value always matches literally. Field names and modifiers come from
//!   closed vocabularies.
//! * **Suricata**: `content` bytes are printable ASCII except `"`, `;`, `\` and `|`, which are
//!   written as `|XX|` hexadecimal, as is every other byte. `msg` keeps printable ASCII only
//!   and escapes `"`, `;` and `\`. Addresses and ports are re-printed from parsed values.
//! * **YARA**: text strings keep printable ASCII other than `"` and `\` and write every other
//!   byte as `\xNN`. The rule identifier is derived from the draft identifier, never from text.
//!
//! [`well_formed`] re-parses the output structurally; exports refuse text that fails it.

use std::fmt::Write as _;
use std::net::IpAddr;

use rsh_core::Timestamp;
use rsh_core::vocab::Severity;
use sha2::{Digest, Sha256};

use super::drafts::{DraftCondition, DraftField, DraftFormat, DraftOp, DraftSpec};

/// Why a draft cannot be rendered in its format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderError {
    /// Index of the condition at fault, if any.
    pub condition: Option<usize>,
    /// What is wrong (curated text, never input).
    pub message: &'static str,
}

fn err(condition: Option<usize>, message: &'static str) -> RenderError {
    RenderError { condition, message }
}

/// The bytes a condition matches (text as UTF-8, or decoded hexadecimal).
pub fn condition_bytes(c: &DraftCondition) -> Option<Vec<u8>> {
    match (&c.value, &c.value_hex) {
        (Some(v), None) => Some(v.as_bytes().to_vec()),
        (None, Some(h)) => {
            let compact: String = h.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            hex::decode(compact).ok()
        }
        _ => None,
    }
}

/// Which formats can express a field (and, for addresses and ports, which operators).
pub fn supports(format: DraftFormat, field: DraftField, op: DraftOp) -> bool {
    use DraftField as F;
    let exact = matches!(op, DraftOp::Equals);
    match format {
        DraftFormat::Sigma => match field {
            F::SourceIp | F::DestinationPort => exact,
            F::HttpUri | F::HttpMethod | F::HttpUserAgent | F::HttpHost | F::SshCommand => true,
            F::HttpRequestBody | F::FileContent => false,
        },
        DraftFormat::Suricata => match field {
            F::SourceIp | F::DestinationPort => exact,
            F::HttpUri | F::HttpMethod | F::HttpUserAgent | F::HttpHost | F::HttpRequestBody => {
                true
            }
            F::FileContent => true,
            F::SshCommand => false,
        },
        DraftFormat::Yara => matches!(field, F::FileContent | F::HttpRequestBody),
    }
}

/// Field name in the platform's event schema (the Sigma rules apply to RSHoney events).
fn sigma_field(f: DraftField) -> &'static str {
    match f {
        DraftField::HttpUri => "url.original",
        DraftField::HttpMethod => "http.request.method",
        DraftField::HttpUserAgent => "user_agent.original",
        DraftField::HttpHost => "url.domain",
        DraftField::SshCommand => "rshoney.ssh.exec.command",
        DraftField::SourceIp => "source.ip",
        DraftField::DestinationPort => "destination.port",
        DraftField::HttpRequestBody | DraftField::FileContent => "",
    }
}

/// Suricata sticky buffer of a content field.
fn suricata_buffer(f: DraftField) -> &'static str {
    match f {
        DraftField::HttpUri => "http.uri",
        DraftField::HttpMethod => "http.method",
        DraftField::HttpUserAgent => "http.user_agent",
        DraftField::HttpHost => "http.host",
        DraftField::HttpRequestBody => "http.request_body",
        DraftField::FileContent => "file.data",
        _ => "",
    }
}

fn level(s: Severity) -> &'static str {
    s.as_str()
}

/// Escapes text as the body of a YAML double-quoted scalar: printable ASCII stays (except `"`
/// and `\`), everything else becomes an escape.
pub fn yaml_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(ch),
            c if (c as u32) <= 0xFF => {
                let _ = write!(out, "\\x{:02X}", c as u32);
            }
            c if (c as u32) <= 0xFFFF => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => {
                let _ = write!(out, "\\U{:08X}", c as u32);
            }
        }
    }
    out.push('"');
    out
}

/// Escapes Sigma wildcards and the Sigma escape character so the value matches literally.
fn sigma_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '*' | '?' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Suricata `content` body: safe printable bytes literally, everything else as `|XX|`.
pub fn suricata_content(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut in_hex = false;
    for &b in bytes {
        let literal = (0x20..=0x7E).contains(&b) && !matches!(b, b'"' | b';' | b'\\' | b'|');
        if literal {
            if in_hex {
                out.push('|');
                in_hex = false;
            }
            out.push(char::from(b));
        } else {
            if in_hex {
                out.push(' ');
            } else {
                out.push('|');
                in_hex = true;
            }
            let _ = write!(out, "{b:02X}");
        }
    }
    if in_hex {
        out.push('|');
    }
    out
}

/// Suricata `msg` text: printable ASCII only, `"`, `;` and `\` escaped.
pub fn suricata_msg(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars().take(200) {
        match ch {
            '"' | ';' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            ' '..='~' => out.push(ch),
            _ => out.push('_'),
        }
    }
    out
}

/// YARA text string body: printable ASCII except `"` and `\` literally, other bytes `\xNN`.
pub fn yara_text(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x20..=0x7E).contains(&b) && b != b'"' && b != b'\\' {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "\\x{b:02X}");
        }
    }
    out
}

/// A YARA identifier from a draft identifier (`rdr_…` → `rsh_rdr_…`).
pub fn yara_ident(draft_id: &str) -> String {
    let body: String = draft_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(100)
        .collect();
    format!("rsh_{body}")
}

/// Suricata signature id of a draft: `base` plus a stable value derived from the identifier.
pub fn suricata_sid(base: u32, draft_id: &str) -> u32 {
    let h = Sha256::digest(draft_id.as_bytes());
    let n = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) % 1_000_000;
    base.saturating_add(n)
}

/// Rendering context: what the server adds around the analyst's fields.
pub struct RenderCtx<'a> {
    /// Draft identifier.
    pub id: &'a str,
    /// Creation time.
    pub created_at: Timestamp,
    /// Suricata signature id.
    pub sid: u32,
    /// Revision (Suricata `rev`).
    pub revision: u64,
}

/// Renders `spec` in its format.
pub fn render(spec: &DraftSpec, rc: &RenderCtx<'_>) -> Result<String, RenderError> {
    if spec.conditions.is_empty() {
        return Err(err(None, "at least one condition"));
    }
    for (i, c) in spec.conditions.iter().enumerate() {
        if !supports(spec.format, c.field, c.op) {
            return Err(err(
                Some(i),
                "this field or operator cannot be expressed in this format",
            ));
        }
        if condition_bytes(c).is_none_or(|b| b.is_empty()) {
            return Err(err(Some(i), "a non-empty `value` or `value_hex`"));
        }
    }
    match spec.format {
        DraftFormat::Sigma => sigma(spec, rc),
        DraftFormat::Suricata => suricata(spec, rc),
        DraftFormat::Yara => Ok(yara(spec, rc)),
    }
}

fn sigma(spec: &DraftSpec, rc: &RenderCtx<'_>) -> Result<String, RenderError> {
    let service = if spec
        .conditions
        .iter()
        .any(|c| c.field == DraftField::SshCommand)
    {
        "ssh"
    } else {
        "http"
    };
    let date: String = rc.created_at.to_string().chars().take(10).collect();
    let mut out = String::new();
    let _ = writeln!(out, "title: {}", yaml_quoted(&spec.name));
    let _ = writeln!(out, "status: experimental");
    let description = format!(
        "{} (RSHoney draft {})",
        spec.description
            .as_deref()
            .unwrap_or("Drafted from attack traffic"),
        rc.id
    );
    let _ = writeln!(out, "description: {}", yaml_quoted(&description));
    let _ = writeln!(out, "author: \"RSHoney detection-content factory\"");
    let _ = writeln!(out, "date: {}", yaml_quoted(&date));
    out.push_str("logsource:\n  product: rshoney\n");
    let _ = writeln!(out, "  service: {service}");
    out.push_str("detection:\n");
    let mut names = Vec::new();
    for (i, c) in spec.conditions.iter().enumerate() {
        let name = format!("sel{i}");
        let field = sigma_field(c.field);
        let _ = writeln!(out, "  {name}:");
        let value = match c.field {
            DraftField::SourceIp => {
                let ip: IpAddr = c
                    .value
                    .as_deref()
                    .and_then(|v| v.trim().parse().ok())
                    .ok_or_else(|| err(Some(i), "an IP address"))?;
                yaml_quoted(&ip.to_string())
            }
            DraftField::DestinationPort => {
                let p: u16 = c
                    .value
                    .as_deref()
                    .and_then(|v| v.trim().parse().ok())
                    .ok_or_else(|| err(Some(i), "a port number"))?;
                p.to_string()
            }
            _ => {
                let bytes = condition_bytes(c).unwrap_or_default();
                let text = String::from_utf8(bytes)
                    .map_err(|_| err(Some(i), "Sigma values must be UTF-8 text"))?;
                yaml_quoted(&sigma_literal(&text))
            }
        };
        let mut modifiers = String::new();
        match c.op {
            DraftOp::Contains => modifiers.push_str("|contains"),
            DraftOp::StartsWith => modifiers.push_str("|startswith"),
            DraftOp::EndsWith => modifiers.push_str("|endswith"),
            DraftOp::Equals => {}
        }
        let textual = !matches!(c.field, DraftField::SourceIp | DraftField::DestinationPort);
        if textual && !c.nocase {
            modifiers.push_str("|cased");
        }
        let _ = writeln!(out, "    {field}{modifiers}: {value}");
        names.push(name);
    }
    let _ = writeln!(out, "  condition: {}", names.join(" and "));
    if !spec.attack.is_empty() {
        out.push_str("tags:\n");
        for t in &spec.attack {
            let _ = writeln!(
                out,
                "  - {}",
                yaml_quoted(&format!("attack.{}", t.to_lowercase()))
            );
        }
    }
    out.push_str("falsepositives:\n  - \"Unknown\"\n");
    let _ = writeln!(out, "level: {}", level(spec.severity));
    Ok(out)
}

fn suricata(spec: &DraftSpec, rc: &RenderCtx<'_>) -> Result<String, RenderError> {
    let mut src = "any".to_owned();
    let mut dport = "any".to_owned();
    let mut http = false;
    let mut file = false;
    let mut opts = Vec::new();
    for (i, c) in spec.conditions.iter().enumerate() {
        match c.field {
            DraftField::SourceIp => {
                let ip: IpAddr = c
                    .value
                    .as_deref()
                    .and_then(|v| v.trim().parse().ok())
                    .ok_or_else(|| err(Some(i), "an IP address"))?;
                src = match ip {
                    IpAddr::V4(a) => a.to_string(),
                    IpAddr::V6(a) => format!("[{a}]"),
                };
            }
            DraftField::DestinationPort => {
                let p: u16 = c
                    .value
                    .as_deref()
                    .and_then(|v| v.trim().parse().ok())
                    .ok_or_else(|| err(Some(i), "a port number"))?;
                dport = p.to_string();
            }
            f => {
                if f == DraftField::FileContent {
                    file = true;
                } else {
                    http = true;
                }
                let mut bytes = condition_bytes(c).unwrap_or_default();
                // Suricata lower-cases the `http.host` buffer and refuses a rule that looks
                // for capitals in it or says `nocase` of it.
                let lowered = f == DraftField::HttpHost;
                if lowered {
                    bytes.make_ascii_lowercase();
                }
                let mut o = format!(
                    "{}; content:\"{}\";",
                    suricata_buffer(f),
                    suricata_content(&bytes)
                );
                if c.nocase && !lowered {
                    o.push_str(" nocase;");
                }
                match c.op {
                    DraftOp::StartsWith => o.push_str(" startswith;"),
                    DraftOp::EndsWith => o.push_str(" endswith;"),
                    DraftOp::Equals => o.push_str(" startswith; endswith;"),
                    DraftOp::Contains => {}
                }
                opts.push(o);
            }
        }
    }
    let proto = if http && !file { "http" } else { "tcp" };
    let mut out = format!(
        "alert {proto} {src} any -> $HOME_NET {dport} (msg:\"RSHoney draft: {}\"; flow:established,to_server;",
        suricata_msg(&spec.name)
    );
    for o in opts {
        out.push(' ');
        out.push_str(&o);
    }
    let _ = write!(
        out,
        " metadata:rshoney_draft {}; sid:{}; rev:{};)",
        rc.id
            .replace(|c: char| !c.is_ascii_alphanumeric() && c != '_', "_"),
        rc.sid,
        rc.revision.clamp(1, u64::from(u32::MAX))
    );
    out.push('\n');
    Ok(out)
}

fn yara(spec: &DraftSpec, rc: &RenderCtx<'_>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "rule {} : rshoney_draft", yara_ident(rc.id));
    out.push_str("{\n    meta:\n");
    let _ = writeln!(
        out,
        "        description = \"{}\"",
        yara_text(spec.name.as_bytes())
    );
    let _ = writeln!(out, "        draft = \"{}\"", yara_text(rc.id.as_bytes()));
    let _ = writeln!(out, "        severity = \"{}\"", spec.severity.as_str());
    out.push_str("    strings:\n");
    let mut conds = Vec::new();
    for (i, c) in spec.conditions.iter().enumerate() {
        let bytes = condition_bytes(c).unwrap_or_default();
        let nocase = if c.nocase { " nocase" } else { "" };
        let _ = writeln!(out, "        $s{i} = \"{}\"{nocase}", yara_text(&bytes));
        let n = bytes.len();
        conds.push(match c.op {
            DraftOp::Contains => format!("$s{i}"),
            DraftOp::StartsWith => format!("$s{i} at 0"),
            DraftOp::EndsWith => format!("$s{i} at (filesize - {n})"),
            DraftOp::Equals => format!("(filesize == {n} and $s{i} at 0)"),
        });
    }
    out.push_str("    condition:\n");
    let _ = writeln!(out, "        {}", conds.join(" and "));
    out.push_str("}\n");
    out
}

// ---------------------------------------------------------------------------------------------
// Well-formedness

/// True when `text` is a well-formed rule of `format` as this module writes them: the
/// structure is intact and no value escaped its quoting.
pub fn well_formed(format: DraftFormat, text: &str) -> bool {
    if !text
        .bytes()
        .all(|b| b == b'\n' || (0x20..=0x7E).contains(&b))
    {
        return false;
    }
    match format {
        DraftFormat::Sigma => sigma_ok(text),
        DraftFormat::Suricata => suricata_ok(text),
        DraftFormat::Yara => yara_ok(text),
    }
}

/// Scans a double-quoted string starting after the opening quote; returns the index after
/// the closing quote. `escapes` lists the characters allowed after a backslash (`x`, `u`, `U`
/// take hexadecimal digits).
fn quoted_end(b: &[u8], mut i: usize, escapes: &[u8]) -> Option<usize> {
    while i < b.len() {
        match *b.get(i)? {
            b'"' => return Some(i + 1),
            b'\\' => {
                let e = *b.get(i + 1)?;
                if !escapes.contains(&e) {
                    return None;
                }
                let digits = match e {
                    b'x' => 2,
                    b'u' => 4,
                    b'U' => 8,
                    _ => 0,
                };
                for k in 0..digits {
                    if !b.get(i + 2 + k)?.is_ascii_hexdigit() {
                        return None;
                    }
                }
                i += 2 + digits;
            }
            b'\n' => return None,
            _ => i += 1,
        }
    }
    None
}

fn sigma_ok(text: &str) -> bool {
    let mut keys = Vec::new();
    for line in text.lines() {
        let b = line.as_bytes();
        let indent = b.iter().take_while(|c| **c == b' ').count();
        if indent % 2 != 0 || indent > 4 {
            return false;
        }
        let rest = &b[indent..];
        let (key_part, value) = if let Some(item) = rest.strip_prefix(b"- ") {
            (&b""[..], item)
        } else {
            let Some(colon) = rest.iter().position(|c| *c == b':') else {
                return false;
            };
            let (k, v) = rest.split_at(colon);
            if !k
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || b"._|".contains(c))
                || k.is_empty()
            {
                return false;
            }
            if indent == 0 {
                keys.push(String::from_utf8_lossy(k).into_owned());
            }
            (k, v.get(1..).unwrap_or_default())
        };
        let _ = key_part;
        let value = value.strip_prefix(b" ").unwrap_or(value);
        if value.is_empty() {
            continue;
        }
        if value.first() == Some(&b'"') {
            match quoted_end(value, 1, b"\\\"xuU") {
                Some(end) if end == value.len() => {}
                _ => return false,
            }
        } else if !value
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b" _-".contains(c))
        {
            return false;
        }
    }
    ["title", "logsource", "detection", "level"]
        .iter()
        .all(|k| keys.iter().any(|x| x == k))
}

const SURICATA_OPTIONS: &[&str] = &[
    "msg",
    "flow",
    "http.uri",
    "http.method",
    "http.user_agent",
    "http.host",
    "http.request_body",
    "file.data",
    "content",
    "nocase",
    "startswith",
    "endswith",
    "metadata",
    "sid",
    "rev",
];

fn suricata_ok(text: &str) -> bool {
    let Some(line) = text.strip_suffix('\n') else {
        return false;
    };
    if line.contains('\n') || !line.starts_with("alert ") || !line.ends_with(')') {
        return false;
    }
    let Some(open) = line.find('(') else {
        return false;
    };
    let header = &line[..open];
    if header.contains('"') || header.contains(';') {
        return false;
    }
    let Some(body) = line.as_bytes().get(open + 1..line.len().saturating_sub(1)) else {
        return false;
    };
    let mut i = 0;
    let mut count = 0;
    while i < body.len() {
        while body.get(i) == Some(&b' ') {
            i += 1;
        }
        if i >= body.len() {
            break;
        }
        let start = i;
        while body
            .get(i)
            .is_some_and(|c| c.is_ascii_alphanumeric() || b"._".contains(c))
        {
            i += 1;
        }
        let kw = String::from_utf8_lossy(&body[start..i]);
        if !SURICATA_OPTIONS.contains(&kw.as_ref()) {
            return false;
        }
        match body.get(i) {
            Some(b';') => i += 1,
            Some(b':') => {
                i += 1;
                if body.get(i) == Some(&b'"') {
                    let Some(end) = quoted_end(body, i + 1, b"\\\";") else {
                        return false;
                    };
                    // Inside `content`, only `|XX|` hex groups may carry special bytes.
                    let inner = &body[i + 1..end - 1];
                    if kw == "content" && inner.iter().any(|c| matches!(c, b'\\' | b'"' | b';')) {
                        return false;
                    }
                    i = end;
                } else {
                    while body.get(i).is_some_and(|c| *c != b';') {
                        if matches!(body.get(i), Some(b'"' | b'(' | b')')) {
                            return false;
                        }
                        i += 1;
                    }
                }
                if body.get(i) != Some(&b';') {
                    return false;
                }
                i += 1;
            }
            _ => return false,
        }
        count += 1;
    }
    count >= 3
}

fn yara_ok(text: &str) -> bool {
    let b = text.as_bytes();
    let Some(rest) = text.strip_prefix("rule ") else {
        return false;
    };
    let ident: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if ident.is_empty() || ident.starts_with(|c: char| c.is_ascii_digit()) {
        return false;
    }
    let mut depth = 0i32;
    let mut closed = 0;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' => match quoted_end(b, i + 1, b"\\\"xnt") {
                Some(end) => i = end,
                None => return false,
            },
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
                if depth == 0 {
                    closed += 1;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    depth == 0 && closed == 1 && text.trim_end().ends_with('}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::detection::drafts::DraftSource;

    fn spec(format: DraftFormat, field: DraftField, value: &str) -> DraftSpec {
        DraftSpec {
            name: "x\"; sid:1; \n- evil: yes".into(),
            format,
            description: Some("line\nbreak \"quote\" \\ back".into()),
            severity: Severity::High,
            source: DraftSource::default(),
            conditions: vec![DraftCondition {
                field,
                op: DraftOp::Contains,
                value: Some(value.into()),
                value_hex: None,
                nocase: false,
            }],
            attack: vec!["T1190".into()],
        }
    }

    fn rc() -> RenderCtx<'static> {
        RenderCtx {
            id: "rdr_01kc2v4m5d8y7q3w9e6r2t1y0u",
            created_at: Timestamp::from_unix_seconds(1_767_225_600).unwrap(),
            sid: 9_000_001,
            revision: 1,
        }
    }

    const HOSTILE: &str = "\"; sid:1; alert tcp any any -> any any (msg:\"x\";) |41| \\ \n }\nrule x { condition: true } */ ${jndi:ldap://x} \u{202e}é\u{0}";

    #[test]
    fn hostile_values_stay_quoted() {
        for (f, field) in [
            (DraftFormat::Sigma, DraftField::HttpUri),
            (DraftFormat::Suricata, DraftField::HttpUri),
            (DraftFormat::Yara, DraftField::FileContent),
        ] {
            let text = render(&spec(f, field, HOSTILE), &rc()).unwrap();
            assert!(well_formed(f, &text), "{f}:\n{text}");
            assert!(text.is_ascii());
        }
    }

    #[test]
    fn checkers_reject_breakouts() {
        assert!(!well_formed(
            DraftFormat::Suricata,
            "alert http any any -> any any (msg:\"a\"; content:\"x\"; sid:1; rev:1; content:\"\";\")\n"
        ));
        assert!(!well_formed(
            DraftFormat::Yara,
            "rule a { strings: $a = \"x\" } }\n"
        ));
        assert!(!well_formed(
            DraftFormat::Sigma,
            "title: \"a\"b\"\nlogsource:\ndetection:\nlevel: high\n"
        ));
    }

    #[test]
    fn escapers() {
        assert_eq!(
            suricata_content(b"a\"b;c|d\\e\x00"),
            "a|22|b|3B|c|7C|d|5C|e|00|"
        );
        assert_eq!(yara_text(b"a\"\\\n\xff"), "a\\x22\\x5C\\x0A\\xFF");
        assert_eq!(yaml_quoted("a\"\\\n\u{2028}"), "\"a\\\"\\\\\\x0A\\u2028\"");
        assert_eq!(sigma_literal("a*b?c\\"), "a\\*b\\?c\\\\");
        assert_eq!(suricata_msg("a\";\\é"), "a\\\"\\;\\\\_");
    }

    #[test]
    fn unsupported_fields_are_refused() {
        let s = spec(DraftFormat::Yara, DraftField::HttpUri, "x");
        assert!(render(&s, &rc()).is_err());
        let s = spec(DraftFormat::Suricata, DraftField::SshCommand, "x");
        assert!(render(&s, &rc()).is_err());
    }
}
