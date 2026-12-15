//! Importer for the text output of common walk tools, in numeric-identifier form
//! (net-snmp `snmpwalk -On` / `snmpbulkwalk -On`, optionally with `-Oe -Ot`).
//!
//! The importer keeps the type of every value and flags what the text form cannot preserve:
//!
//! * the original encoding forms (length octets, integer padding, a raw element that was
//!   malformed on the device) are never visible in text: every instance is re-encoded with
//!   the persona's value encoding unless a later capture supplies `raw`;
//! * `STRING:` values are the tool's rendering of the octets: a MIB display hint, escaped
//!   quotes or non-UTF-8 octets may differ from the bytes on the wire (`Hex-STRING:` is
//!   exact);
//! * `Opaque:` values rendered as a decoded float or double, enumerated `INTEGER`s with
//!   labels, values followed by units, and `Wrong Type` annotations.
//!
//! Lines that cannot be parsed (textual identifiers, unknown types) are reported and skipped.

use std::collections::BTreeSet;

use serde::Serialize;

use crate::oid::Oid;
use crate::store::{InstanceDesc, Scalar, TREE_FORMAT, TreeDescriptor};
use crate::value::ValueType;

/// What the import did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ImportReport {
    /// Logical records read (multi-line values count once).
    pub records: usize,
    /// Instances imported.
    pub imported: usize,
    /// Records skipped: (line number, reason).
    pub skipped: Vec<(usize, String)>,
    /// Instances flagged: (identifier, what the text could not preserve).
    pub flagged: Vec<(Oid, String)>,
    /// Identifiers that were not in increasing order in the walk (an agent defect worth
    /// reproducing, or a tool artefact).
    pub out_of_order: Vec<Oid>,
    /// Duplicated identifiers (the first is kept).
    pub duplicates: Vec<Oid>,
    /// Whether the walk ended with an end-of-view or no-such marker line.
    pub end_marker: Option<String>,
}

fn unquote(s: &str) -> Option<(String, bool)> {
    let s = s.trim_end_matches(['\r', '\n']);
    let inner = s.strip_prefix('"')?;
    let inner = inner.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut escaped = false;
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(n) => {
                    escaped = true;
                    out.push(n);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    Some((out, escaped))
}

fn hex_of(s: &str) -> Option<String> {
    let clean: String = s.split_whitespace().collect();
    if clean.len().is_multiple_of(2) && clean.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(clean.to_ascii_lowercase())
    } else {
        None
    }
}

/// Leading number (optionally inside `label(n)` or `(n) rendering`), and whether anything
/// else followed it.
fn number_of(s: &str) -> Option<(String, bool)> {
    let t = s.trim();
    if let (Some(open), Some(close)) = (t.find('('), t.find(')'))
        && open < close
    {
        let inner = t.get(open + 1..close)?.trim();
        if !inner.is_empty()
            && inner
                .trim_start_matches('-')
                .chars()
                .all(|c| c.is_ascii_digit())
        {
            let extra = !t.get(close + 1..).unwrap_or("").trim().is_empty() || open > 0;
            return Some((inner.to_owned(), extra));
        }
    }
    let mut end = 0;
    for (i, c) in t.char_indices() {
        if c.is_ascii_digit() || (i == 0 && c == '-') {
            end = i + c.len_utf8();
        } else {
            break;
        }
    }
    let num = t.get(..end)?;
    if num.is_empty() || num == "-" {
        return None;
    }
    Some((num.to_owned(), end < t.len()))
}

struct Parsed {
    ty: ValueType,
    value: Option<Scalar>,
    hex: Option<String>,
    flags: Vec<String>,
}

fn parse_value(rest: &str) -> Result<Parsed, String> {
    let mut rest = rest.trim_start();
    let mut flags = Vec::new();
    if let Some(r) = rest.strip_prefix("Wrong Type (should be ") {
        let close = r.find("):").ok_or("unterminated Wrong Type annotation")?;
        flags.push(format!(
            "wrong type annotation: {}",
            r.get(..close).unwrap_or("")
        ));
        rest = r.get(close + 2..).unwrap_or("").trim_start();
    }
    let p = |ty, value, hex, flags| {
        Ok(Parsed {
            ty,
            value,
            hex,
            flags,
        })
    };
    if rest == "\"\"" {
        return p(
            ValueType::OctetString,
            Some(Scalar::Text(String::new())),
            None,
            flags,
        );
    }
    let (ty, body) = match rest.split_once(':') {
        Some((t, b)) => (t.trim(), b.trim_start()),
        None => {
            return match rest.trim() {
                "NULL" => p(ValueType::Null, None, None, flags),
                other => Err(format!("unrecognised value {other:?}")),
            };
        }
    };
    let num = |s: &str, flags: &mut Vec<String>| -> Result<String, String> {
        let (n, extra) = number_of(s).ok_or_else(|| format!("no number in {s:?}"))?;
        if extra {
            flags.push(format!(
                "rendered value {:?}: label, units or hint dropped",
                s.trim()
            ));
        }
        Ok(n)
    };
    match ty {
        "STRING" => {
            let (text, escaped) = match unquote(body) {
                Some(t) => t,
                None if !body.starts_with('"') => {
                    // Hinted renderings (`STRING: 2:0:5e:10:0:1`) come unquoted.
                    flags.push("unquoted STRING: rendered through a display hint".into());
                    (body.trim_end().to_owned(), false)
                }
                None => return Err(format!("unterminated string {body:?}")),
            };
            if escaped {
                flags.push("string contained escapes: octets assumed to be the text shown".into());
            }
            if looks_like_display_hint(&text) {
                flags.push(
                    "colon-separated hex text: probably a display hint (e.g. PhysAddress); \
                     the octets on the wire may differ"
                        .into(),
                );
            }
            p(
                ValueType::OctetString,
                Some(Scalar::Text(text)),
                None,
                flags,
            )
        }
        "Hex-STRING" => {
            let h = hex_of(body).ok_or_else(|| format!("bad hex {body:?}"))?;
            p(ValueType::OctetString, None, Some(h), flags)
        }
        "BITS" => {
            // `BITS: 80 40 name(0) other(9)`: the octets come first, labels follow.
            let octets: Vec<&str> = body
                .split_whitespace()
                .take_while(|t| t.len() == 2 && t.chars().all(|c| c.is_ascii_hexdigit()))
                .collect();
            let h = hex_of(&octets.join(" ")).ok_or_else(|| format!("bad BITS {body:?}"))?;
            flags.push("BITS rendering: labels dropped".into());
            p(ValueType::OctetString, None, Some(h), flags)
        }
        "INTEGER" => {
            let n = num(body, &mut flags)?;
            p(ValueType::Integer, Some(Scalar::Text(n)), None, flags)
        }
        "Counter32" | "Gauge32" | "Unsigned32" | "UInteger32" | "Counter64" | "Timeticks" => {
            // `Timeticks: (12345) 0:02:03.45` carries the exact value in parentheses.
            let n = if ty == "Timeticks" && body.trim_start().starts_with('(') {
                number_of(body)
                    .map(|(n, _)| n)
                    .ok_or_else(|| format!("no number in {body:?}"))?
            } else {
                num(body, &mut flags)?
            };
            let t = match ty {
                "Counter32" => ValueType::Counter32,
                "Gauge32" | "Unsigned32" => ValueType::Gauge32,
                "UInteger32" => ValueType::Uinteger32,
                "Counter64" => ValueType::Counter64,
                _ => ValueType::Timeticks,
            };
            p(t, Some(Scalar::Text(n)), None, flags)
        }
        "IpAddress" | "Network Address" => {
            let b = body.trim();
            if b.parse::<std::net::Ipv4Addr>().is_ok() {
                p(
                    ValueType::IpAddress,
                    Some(Scalar::Text(b.to_owned())),
                    None,
                    flags,
                )
            } else if let Some(h) = hex_of(&b.replace(':', " ")) {
                p(ValueType::IpAddress, None, Some(h), flags)
            } else {
                Err(format!("bad address {b:?}"))
            }
        }
        // net-snmp renders a zero-length OID as `.0` (and `06 01 00` as `.0.0`); a single
        // arc cannot come from a standard decoding, so `.0` is read as zero-length.
        "OID" if matches!(body.trim(), "" | "." | ".0" | "0") => {
            flags.push("zero-length OID rendering (`.0`): zero-length encoding assumed".into());
            p(
                ValueType::Oid,
                Some(Scalar::Text(String::new())),
                None,
                flags,
            )
        }
        "OID" => {
            let o: Oid = body
                .trim()
                .parse()
                .map_err(|_| format!("textual or bad OID value {body:?} (use -On)"))?;
            p(
                ValueType::Oid,
                Some(Scalar::Text(o.to_string())),
                None,
                flags,
            )
        }
        "Opaque" => {
            if let Some(h) = hex_of(body) {
                p(ValueType::Opaque, None, Some(h), flags)
            } else {
                flags.push(format!(
                    "Opaque rendered as {:?}: original encoding lost",
                    body.trim()
                ));
                p(ValueType::Opaque, None, Some(String::new()), flags)
            }
        }
        "NULL" => p(ValueType::Null, None, None, flags),
        other => Err(format!("unsupported type {other:?}")),
    }
}

/// Parses walk output into a tree descriptor and a report. `source` records provenance.
pub fn import_walk(text: &str, source: &str) -> (TreeDescriptor, ImportReport) {
    let mut report = ImportReport::default();
    let mut instances: Vec<InstanceDesc> = Vec::new();
    let mut seen: BTreeSet<Oid> = BTreeSet::new();
    let mut objects: BTreeSet<Oid> = BTreeSet::new();
    let mut last: Option<Oid> = None;
    // Join continuation lines: a record starts with an identifier followed by " = ".
    let mut records: Vec<(usize, String)> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        // net-snmp's v1 walk ends with a bare "End of MIB" line.
        if line.trim() == "End of MIB" {
            report.end_marker = Some("End of MIB".into());
            continue;
        }
        let starts_record = line.split_once(" = ").is_some_and(|(o, _)| {
            o.trim().starts_with('.')
                || o.trim().starts_with(|c: char| c.is_ascii_digit())
                || o.contains("::")
        });
        let in_string = records.last().is_some_and(|(_, r)| {
            let body = r.split_once(" = ").map(|x| x.1).unwrap_or("");
            body.starts_with("STRING: \"") && !string_closed(body.trim_start_matches("STRING: "))
        });
        if starts_record && !in_string {
            records.push((i + 1, line.to_owned()));
        } else if let Some((_, r)) = records.last_mut() {
            r.push('\n');
            r.push_str(line);
        } else if !line.trim().is_empty() {
            report
                .skipped
                .push((i + 1, "text before the first record".into()));
        }
    }
    for (line_no, rec) in records {
        report.records += 1;
        let Some((oid_text, rest)) = rec.split_once(" = ") else {
            report.skipped.push((line_no, "no ' = ' separator".into()));
            continue;
        };
        let rest_trim = rest.trim();
        if rest_trim.starts_with("No more variables left")
            || rest_trim.starts_with("No Such Object")
            || rest_trim.starts_with("No Such Instance")
        {
            report.end_marker = Some(rest_trim.to_owned());
            continue;
        }
        let oid: Oid = match oid_text.trim().parse() {
            Ok(o) => o,
            Err(_) => {
                report.skipped.push((
                    line_no,
                    format!("not a numeric identifier: {:?}", oid_text.trim()),
                ));
                continue;
            }
        };
        let parsed = match parse_value(rest) {
            Ok(p) => p,
            Err(e) => {
                report.skipped.push((line_no, e));
                continue;
            }
        };
        if !seen.insert(oid.clone()) {
            report.duplicates.push(oid);
            continue;
        }
        if last.as_ref().is_some_and(|l| &oid <= l) {
            report.out_of_order.push(oid.clone());
        }
        last = Some(oid.clone());
        if oid.arcs().last() == Some(&0) && oid.len() > 1 {
            objects.insert(Oid::from(&oid.arcs()[..oid.len() - 1]));
        }
        for f in &parsed.flags {
            report.flagged.push((oid.clone(), f.clone()));
        }
        let note = (!parsed.flags.is_empty()).then(|| parsed.flags.join("; "));
        instances.push(InstanceDesc {
            oid,
            value_type: parsed.ty,
            value: parsed.value,
            hex: parsed.hex,
            raw: None,
            dynamic: None,
            note,
        });
        report.imported += 1;
    }
    (
        TreeDescriptor {
            format: TREE_FORMAT.into(),
            source: source.to_owned(),
            objects: objects.into_iter().collect(),
            instances,
        },
        report,
    )
}

fn raw_value(raw: &str) -> Option<crate::value::Value> {
    let bytes = crate::persona::parse_hex(raw).ok()?;
    let opts = crate::ber::DecodeOptions::lenient();
    let mut ctx = crate::ber::DecodeCtx::new(&opts);
    let mut cur = crate::ber::Cursor::new(&bytes);
    let tlv = cur.read_tlv(&mut ctx).ok()?;
    crate::value::Value::decode(&tlv, &bytes, &mut ctx).ok()
}

/// `0:1a:2b:3c:4d:5e`-like text, the usual rendering of a hinted octet string.
fn looks_like_display_hint(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() >= 2
        && parts
            .iter()
            .all(|p| (1..=2).contains(&p.len()) && p.chars().all(|c| c.is_ascii_hexdigit()))
}

fn string_closed(s: &str) -> bool {
    // `s` starts with a quote; closed when an unescaped quote ends it.
    let Some(inner) = s.strip_prefix('"') else {
        return true;
    };
    let mut escaped = false;
    let mut closed_at_end = false;
    for c in inner.chars() {
        closed_at_end = false;
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            closed_at_end = true;
        }
    }
    closed_at_end
}

/// Renders a store back to `snmpwalk -On -Oe -Ot`-like text (for round-trip tests and for
/// comparing a decoy's walk with the capture it came from).
pub fn render_walk(desc: &TreeDescriptor) -> String {
    let mut out = String::new();
    let mut sorted: Vec<&InstanceDesc> = desc.instances.iter().collect();
    sorted.sort_by(|a, b| a.oid.cmp(&b.oid));
    for i in sorted {
        // Dynamic instances have no static value; raw elements are decoded leniently.
        if i.dynamic.is_some() {
            continue;
        }
        let v = match &i.raw {
            Some(raw) => match raw_value(raw) {
                Some(v) => v,
                None => continue,
            },
            None => match crate::store::instance_value(i) {
                Ok(v) => v,
                Err(_) => continue,
            },
        };
        out.push_str(&format!(".{} = {}\n", i.oid, render_value(&v)));
    }
    out
}

/// Renders one value as net-snmp numeric output does with `-Oe -Ot`.
pub fn render_value(v: &crate::value::Value) -> String {
    use crate::value::Value as V;
    match v {
        V::Integer(i) => format!("INTEGER: {i}"),
        V::OctetString(b) => {
            if b.is_empty() {
                "\"\"".to_owned()
            } else if let Ok(s) = std::str::from_utf8(b)
                && s.chars()
                    .all(|c| !c.is_control() || c == '\n' || c == '\r' || c == '\t')
            {
                format!(
                    "STRING: \"{}\"",
                    s.replace('\\', "\\\\").replace('"', "\\\"")
                )
            } else {
                let h: Vec<String> = b.iter().map(|x| format!("{x:02X}")).collect();
                format!("Hex-STRING: {} ", h.join(" "))
            }
        }
        V::Null => "NULL".to_owned(),
        V::ObjectId(o) => format!("OID: .{o}"),
        V::IpAddress(b) if b.len() == 4 => format!(
            "IpAddress: {}.{}.{}.{}",
            b.first().copied().unwrap_or(0),
            b.get(1).copied().unwrap_or(0),
            b.get(2).copied().unwrap_or(0),
            b.get(3).copied().unwrap_or(0)
        ),
        V::IpAddress(b) => format!("IpAddress: {}", hex::encode(b)),
        V::Counter32(n) => format!("Counter32: {n}"),
        V::Gauge32(n) => format!("Gauge32: {n}"),
        V::TimeTicks(n) => format!("Timeticks: {n}"),
        V::Opaque(b) => {
            let h: Vec<String> = b.iter().map(|x| format!("{x:02X}")).collect();
            format!("Opaque: {}", h.join(" "))
        }
        V::Counter64(n) => format!("Counter64: {n}"),
        V::NoSuchObject => "No Such Object available on this agent at this OID".to_owned(),
        V::NoSuchInstance => "No Such Instance currently exists at this OID".to_owned(),
        V::EndOfMibView => {
            "No more variables left in this MIB View (It is past the end of the MIB tree)"
                .to_owned()
        }
        V::Other { tag, content } => format!("Opaque: {:02X} {}", tag, hex::encode(content)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_forms() {
        let text = "\
.1.3.6.1.2.1.1.1.0 = STRING: \"Example \\\"device\\\"\"
.1.3.6.1.2.1.1.2.0 = OID: .1.3.6.1.4.1.32473.1
.1.3.6.1.2.1.1.3.0 = Timeticks: (12345) 0:02:03.45
.1.3.6.1.2.1.1.4.0 = \"\"
.1.3.6.1.2.1.1.5.0 = STRING: \"two
lines\"
.1.3.6.1.2.1.2.2.1.6.1 = Hex-STRING: 00 50 56 AB CD EF
.1.3.6.1.2.1.2.2.1.7.1 = INTEGER: up(1)
.1.3.6.1.2.1.2.2.1.10.1 = Counter32: 4294967295
.1.3.6.1.2.1.4.20.1.1.192.0.2.1 = IpAddress: 192.0.2.1
.1.3.6.1.2.1.31.1.1.1.6.1 = Counter64: 18446744073709551615
.1.3.6.1.2.1.25.1.1.0 = Gauge32: 7 seconds
SNMPv2-MIB::sysName.0 = STRING: x
.1.3.6.1.9.9 = No more variables left in this MIB View (It is past the end of the MIB tree)
";
        let (d, r) = import_walk(text, "test");
        assert_eq!(r.imported, 11, "{r:?}");
        assert_eq!(r.skipped.len(), 1);
        assert!(r.end_marker.is_some());
        let get = |o: &str| d.instances.iter().find(|i| i.oid.to_string() == o).unwrap();
        assert_eq!(
            get("1.3.6.1.2.1.1.1.0").value,
            Some(Scalar::Text("Example \"device\"".into()))
        );
        assert_eq!(
            get("1.3.6.1.2.1.1.5.0").value,
            Some(Scalar::Text("two\nlines".into()))
        );
        assert_eq!(
            get("1.3.6.1.2.1.1.3.0").value,
            Some(Scalar::Text("12345".into()))
        );
        assert_eq!(
            get("1.3.6.1.2.1.2.2.1.6.1").hex.as_deref(),
            Some("005056abcdef")
        );
        assert_eq!(
            get("1.3.6.1.2.1.2.2.1.7.1").value,
            Some(Scalar::Text("1".into()))
        );
        assert!(get("1.3.6.1.2.1.2.2.1.7.1").note.is_some());
        assert_eq!(get("1.3.6.1.2.1.1.4.0").value_type, ValueType::OctetString);
        assert!(d.objects.iter().any(|o| o.to_string() == "1.3.6.1.2.1.1.1"));
    }
}
