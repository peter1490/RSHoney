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
//! Lines that cannot be parsed (unknown types, and textual identifiers unless a name map is
//! given) are reported and skipped. With a [`NameMap`] ([`import_walk_with_names`]) textual
//! identifiers (`IF-MIB::ifDescr.1`, `ifDescr.1`, `ifDescr[1]`, `.iso.org.dod…`) and textual
//! OID values are resolved through it; string index parts (`."public"`) are encoded with a
//! length prefix and flagged, since an IMPLIED index cannot be told from the text.

use std::collections::{BTreeMap, BTreeSet};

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

/// Textual names and the identifiers they stand for, as `snmptranslate -Tz` prints them
/// (`"sysDescr"  "1.3.6.1.2.1.1.1"`, quotes optional), one per line. A name may carry its
/// module (`SNMPv2-MIB::sysDescr`); lookups try the module-qualified form, then the bare name.
/// [`parse_mibs`](crate::mib::parse_mibs) builds one from MIB files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NameMap {
    names: BTreeMap<String, Oid>,
}

impl NameMap {
    /// An empty map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `name` for `oid`.
    pub fn insert(&mut self, name: &str, oid: Oid) {
        self.names.insert(name.to_owned(), oid);
    }

    /// Number of names.
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// Whether the map is empty.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Parses `name oid` lines; returns the map and the numbers of the lines it could not
    /// read. Blank lines and lines starting with `#` are ignored.
    pub fn parse(text: &str) -> (Self, Vec<usize>) {
        let mut m = NameMap::new();
        let mut bad = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let mut parts = t.split_whitespace().map(|p| p.trim_matches('"'));
            let (Some(name), Some(oid), None) = (parts.next(), parts.next(), parts.next()) else {
                bad.push(i + 1);
                continue;
            };
            match oid.parse::<Oid>() {
                Ok(o) if !name.is_empty() => m.insert(name, o),
                _ => bad.push(i + 1),
            }
        }
        (m, bad)
    }

    /// The identifier of a name, module-qualified first.
    pub fn get(&self, name: &str) -> Option<&Oid> {
        self.names.get(name).or_else(|| {
            let (_, bare) = name.rsplit_once("::")?;
            self.names.get(bare)
        })
    }

    /// Resolves a textual identifier. Returns the identifier and what was assumed.
    pub fn resolve(&self, text: &str) -> Result<(Oid, Vec<String>), String> {
        let t = text.trim();
        if let Ok(o) = t.parse::<Oid>() {
            return Ok((o, Vec::new()));
        }
        let segments = split_identifier(t)?;
        // The last name decides the prefix; what follows it is the index.
        let named = segments
            .iter()
            .rposition(|s| matches!(s, Segment::Name(_)))
            .ok_or_else(|| format!("no name in identifier {t:?}"))?;
        let Some(Segment::Name(name)) = segments.get(named) else {
            return Err(format!("no name in identifier {t:?}"));
        };
        // A module prefix stays with the first segment only.
        let lookup = if named == 0 {
            name.clone()
        } else {
            name.rsplit_once("::")
                .map_or(name.clone(), |(_, n)| n.to_owned())
        };
        // The three roots of the registration tree (X.660) need no map: net-snmp prints
        // them by name but `snmptranslate -Tz` does not list them.
        let mut arcs = match (self.get(&lookup), lookup.as_str()) {
            (Some(base), _) => base.arcs().to_vec(),
            (None, "ccitt") => vec![0],
            (None, "iso") => vec![1],
            (None, "joint-iso-ccitt") => vec![2],
            (None, _) => return Err(format!("unknown name {lookup:?}")),
        };
        let mut notes = Vec::new();
        for seg in segments.iter().skip(named + 1) {
            match seg {
                Segment::Number(n) => arcs.push(*n),
                Segment::Text(bytes) => {
                    let len = u32::try_from(bytes.len()).map_err(|_| "index too long")?;
                    arcs.push(len);
                    arcs.extend(bytes.iter().map(|b| u32::from(*b)));
                    notes.push(
                        "string index encoded with a length prefix (IMPLIED not known)".into(),
                    );
                }
                Segment::Name(n) => return Err(format!("name {n:?} after the index")),
            }
            if arcs.len() > 128 {
                return Err("identifier longer than 128 sub-identifiers".into());
            }
        }
        Ok((Oid::from(arcs), notes))
    }
}

/// Whether `text` is an identifier written from a root of the registration tree, as
/// net-snmp prints it when no MIB is loaded (`iso.3.6.1…`).
fn starts_at_a_root(text: &str) -> bool {
    let t = text.trim_start();
    ["iso.", "ccitt.", "joint-iso-ccitt."]
        .iter()
        .any(|root| t.starts_with(root))
}

enum Segment {
    Name(String),
    Number(u32),
    Text(Vec<u8>),
}

/// Splits `MOD::name.1."two".3` or `name[1]["two"]` into segments.
fn split_identifier(t: &str) -> Result<Vec<Segment>, String> {
    let mut out = Vec::new();
    let b = t.as_bytes();
    let mut i = 0usize;
    let mut cur = String::new();
    let flush = |cur: &mut String, out: &mut Vec<Segment>| -> Result<(), String> {
        if cur.is_empty() {
            return Ok(());
        }
        let seg = if cur.bytes().all(|c| c.is_ascii_digit()) {
            Segment::Number(
                cur.parse::<u32>()
                    .map_err(|_| format!("arc {cur:?} too large"))?,
            )
        } else {
            Segment::Name(std::mem::take(cur))
        };
        cur.clear();
        out.push(seg);
        Ok(())
    };
    while let Some(&c) = b.get(i) {
        match c {
            b'.' | b'[' | b']' => {
                flush(&mut cur, &mut out)?;
                i += 1;
            }
            b'"' => {
                flush(&mut cur, &mut out)?;
                let mut text = Vec::new();
                i += 1;
                loop {
                    match b.get(i) {
                        None => return Err("unterminated string index".into()),
                        Some(b'\\') => {
                            if let Some(&n) = b.get(i + 1) {
                                text.push(n);
                            }
                            i += 2;
                        }
                        Some(b'"') => {
                            i += 1;
                            break;
                        }
                        Some(&x) => {
                            text.push(x);
                            i += 1;
                        }
                    }
                    if text.len() > 128 {
                        return Err("string index too long".into());
                    }
                }
                out.push(Segment::Text(text));
            }
            _ => {
                cur.push(char::from(c));
                i += 1;
            }
        }
        if out.len() > 160 {
            return Err("identifier too long".into());
        }
    }
    flush(&mut cur, &mut out)?;
    Ok(out)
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

fn parse_value(rest: &str, names: Option<&NameMap>) -> Result<Parsed, String> {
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
        // With MIBs loaded net-snmp writes the same `.0` as `ccitt`, the name of that arc.
        "OID" if matches!(body.trim(), "" | "." | ".0" | "0" | "ccitt") => {
            flags.push("zero-length OID rendering (`.0`): zero-length encoding assumed".into());
            p(
                ValueType::Oid,
                Some(Scalar::Text(String::new())),
                None,
                flags,
            )
        }
        "OID" => {
            let o: Oid = match (body.trim().parse::<Oid>(), names) {
                (Ok(o), _) => o,
                (Err(_), n) if n.is_some() || starts_at_a_root(body) => {
                    let (o, notes) = n
                        .unwrap_or(&NameMap::new())
                        .resolve(body.trim())
                        .map_err(|e| format!("OID value {body:?}: {e}"))?;
                    flags.extend(notes);
                    o
                }
                (Err(_), _) => {
                    return Err(format!("textual or bad OID value {body:?} (use -On)"));
                }
            };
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
    import(text, source, None)
}

/// As [`import_walk`], resolving textual identifiers and OID values through `names`.
pub fn import_walk_with_names(
    text: &str,
    source: &str,
    names: &NameMap,
) -> (TreeDescriptor, ImportReport) {
    import(text, source, Some(names))
}

fn import(text: &str, source: &str, names: Option<&NameMap>) -> (TreeDescriptor, ImportReport) {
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
            let o = o.trim();
            o.starts_with('.')
                || o.starts_with(|c: char| c.is_ascii_digit())
                || o.contains("::")
                || starts_at_a_root(o)
                || names.is_some_and(|n| {
                    !o.contains(' ')
                        && o.split(['.', '['])
                            .next()
                            .is_some_and(|first| n.get(first).is_some())
                })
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
        let mut id_notes = Vec::new();
        let oid: Oid = match (oid_text.trim().parse(), names) {
            (Ok(o), _) => o,
            (Err(_), n) if n.is_some() || starts_at_a_root(oid_text) => {
                match n.unwrap_or(&NameMap::new()).resolve(oid_text) {
                    Ok((o, notes)) => {
                        id_notes = notes;
                        o
                    }
                    Err(e) => {
                        report
                            .skipped
                            .push((line_no, format!("identifier {:?}: {e}", oid_text.trim())));
                        continue;
                    }
                }
            }
            (Err(_), _) => {
                report.skipped.push((
                    line_no,
                    format!("not a numeric identifier: {:?}", oid_text.trim()),
                ));
                continue;
            }
        };
        let mut parsed = match parse_value(rest, names) {
            Ok(p) => p,
            Err(e) => {
                report.skipped.push((line_no, e));
                continue;
            }
        };
        parsed.flags.extend(id_notes);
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
            exact_objects: vec![],
            engine_id: None,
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
