//! The opsec filter: runs on every document before it leaves the platform.
//!
//! docs/07 §5.4: the list of decoy addresses, personas and profiles is restricted, and a leaked
//! list ends the usefulness of every decoy on it. Outgoing alerts and events therefore lose the
//! fields that reveal decoy internals (decoy identifiers, personas, profiles, which source
//! answered, capture locations, the decoy's own address) and every occurrence of a sensor
//! address or of an operator-declared sensitive string anywhere in the document. A per-destination
//! field allow-list then keeps only what that destination needs.
//!
//! A value cut in two or more between the strings or numbers of one object or array
//! (`["198","51","100","10"]`, a host name in two fields) is looked for too and cut from the
//! parts that hold it. To keep ordinary documents whole, a name is looked for so only when it
//! has at least [`MIN_JOINED_NAME`] bytes, and only across neighbouring texts that are no
//! dates; an address only counts for a sensor host or a network of `/24` (IPv6 `/64`) or
//! longer.
//!
//! Path patterns are dotted: `rshoney.decoy`; `*` matches one key or array index; `**` matches
//! any number of segments (`**.rshoney.decoy` matches at any depth).

use std::net::IpAddr;
use std::ops::Range;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::net::Cidr;
use crate::spellings::{Form, Needles, Reading, address_spans, needle_spans, redact};

/// Replacement for a redacted value or address.
pub const REDACTED: &str = "[redacted]";

/// Up to this many strings and numbers of one object or array are compared pair by pair in
/// both orders for addresses; past it, and for names, only neighbours.
const SPLIT_ALL_PAIRS: usize = 24;
/// Shortest name looked for across values. A shorter one is made by chance of a word and the
/// number or the time beside it (`web` and `1433`, `ssh` and `2026-…`).
pub const MIN_JOINED_NAME: usize = 8;
/// Most bytes of joined values looked at in one document. Values past it that were not
/// looked at are replaced.
pub const MAX_JOINED_BYTES: usize = 32 << 20;
/// How many of those bytes one byte counts as when it is read in every way.
const FULL_READ_COST: usize = 8;
/// Shortest run of base64, and of hexadecimal digits, across a cut that holds a name or an
/// address.
const JOINED_BASE64: usize = 10;
const JOINED_HEX: usize = 14;
/// Most bytes of each side of a cut that are looked at.
const SPLIT_PART: usize = 96;
/// Most neighbouring parts a value is looked for across.
const SPLIT_CHAIN: usize = 8;
/// Longest text of joined neighbours.
const SPLIT_JOINED: usize = 256;

/// What happens to a redacted field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionMode {
    /// The field disappears.
    #[default]
    Remove,
    /// The field's value becomes `"[redacted]"`.
    Replace,
}

/// Opsec rules for one destination.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OpsecPolicy {
    /// Field patterns to redact.
    pub redact_fields: Vec<String>,
    /// How fields are redacted.
    pub mode: RedactionMode,
    /// Sensor and decoy networks: any address inside, anywhere in any string, is replaced.
    pub sensor_networks: Vec<Cidr>,
    /// Strings replaced anywhere (ASCII case-insensitive): persona host names, internal names.
    pub sensitive_strings: Vec<String>,
    /// When set, only fields matching one of these patterns (or inside a matching subtree) are
    /// kept.
    pub allow_fields: Option<Vec<String>>,
    /// Deepest nesting kept; deeper content is replaced.
    pub max_depth: usize,
}

impl Default for OpsecPolicy {
    fn default() -> Self {
        Self::strict_default()
    }
}

impl OpsecPolicy {
    /// Redacts the decoy internals of the docs/06 §2 event shape at any depth.
    pub fn strict_default() -> Self {
        let fields = [
            "**.rshoney.decoy",
            "**.rshoney.response",
            "**.rshoney.capture",
            "**.rshoney.sensor",
            "**.destination.ip",
            "**.destination.address",
            "**.destination.domain",
            "**.destination.nat",
            "**.observer",
            "**.host",
            "**.agent",
        ];
        Self {
            redact_fields: fields.iter().map(|s| (*s).to_owned()).collect(),
            mode: RedactionMode::Remove,
            sensor_networks: Vec::new(),
            sensitive_strings: Vec::new(),
            allow_fields: None,
            max_depth: 32,
        }
    }

    /// No redaction at all (for destinations inside the platform's own trust boundary).
    pub fn none() -> Self {
        Self {
            redact_fields: Vec::new(),
            mode: RedactionMode::Remove,
            sensor_networks: Vec::new(),
            sensitive_strings: Vec::new(),
            allow_fields: None,
            max_depth: 64,
        }
    }

    /// Compiles the patterns.
    pub fn compile(&self) -> OpsecFilter {
        let mut needles: Vec<String> = self
            .sensitive_strings
            .iter()
            .filter(|s| s.len() >= 3)
            .map(|s| s.to_ascii_lowercase())
            .collect();
        // Longest first: a name inside a longer one does not cut it in two.
        needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        OpsecFilter {
            redact: self
                .redact_fields
                .iter()
                .map(|p| parse_pattern(p))
                .collect(),
            mode: self.mode,
            sensor_networks: self.sensor_networks.clone(),
            joined_names: Needles::new(
                needles
                    .iter()
                    .filter(|s| s.len() >= MIN_JOINED_NAME)
                    .map(String::as_bytes),
            ),
            sensitive: needles,
            allow: self
                .allow_fields
                .as_ref()
                .map(|v| v.iter().map(|p| parse_pattern(p)).collect()),
            max_depth: self.max_depth,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PSeg {
    Name(String),
    Any,
    AnyDepth,
}

fn parse_pattern(p: &str) -> Vec<PSeg> {
    p.split('.')
        .filter(|s| !s.is_empty())
        .map(|s| match s {
            "*" => PSeg::Any,
            "**" => PSeg::AnyDepth,
            name => PSeg::Name(name.to_owned()),
        })
        .collect()
}

/// Whether `pattern` matches `path` exactly.
fn matches(pattern: &[PSeg], path: &[String]) -> bool {
    match (pattern.split_first(), path.split_first()) {
        (None, None) => true,
        (None, Some(_)) => false,
        (Some((PSeg::AnyDepth, rest)), _) => {
            if matches(rest, path) {
                return true;
            }
            match path.split_first() {
                Some((_, ptail)) => matches(pattern, ptail),
                None => false,
            }
        }
        (Some(_), None) => false,
        (Some((PSeg::Any, rest)), Some((_, ptail))) => matches(rest, ptail),
        (Some((PSeg::Name(n), rest)), Some((seg, ptail))) => n == seg && matches(rest, ptail),
    }
}

/// Whether `path` is a prefix of something `pattern` could match (so its subtree must be
/// visited).
fn could_match_below(pattern: &[PSeg], path: &[String]) -> bool {
    match (pattern.split_first(), path.split_first()) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some((PSeg::AnyDepth, _)), _) => true,
        (Some((PSeg::Any, rest)), Some((_, ptail))) => could_match_below(rest, ptail),
        (Some((PSeg::Name(n), rest)), Some((seg, ptail))) => {
            n == seg && could_match_below(rest, ptail)
        }
    }
}

/// A compiled [`OpsecPolicy`].
#[derive(Clone, Debug)]
pub struct OpsecFilter {
    redact: Vec<Vec<PSeg>>,
    mode: RedactionMode,
    sensor_networks: Vec<Cidr>,
    sensitive: Vec<String>,
    /// The names long enough to be looked for across values.
    joined_names: Needles,
    allow: Option<Vec<Vec<PSeg>>>,
    max_depth: usize,
}

/// One string or number of an object or array, as far as joining it to another goes.
struct Part {
    text: String,
    /// A text that is no date: a name may be cut from it.
    named: bool,
}

/// What to look for in a joined text that is read as it is written.
#[derive(Clone, Copy)]
struct Look {
    names: bool,
    addresses: bool,
}

/// Whether an address written as usual could be cut between `tail` and `head`: each side has
/// a piece of one (a digit or a colon, or hexadecimal digits). A quick test that spares
/// looking at most pairs of values.
fn address_pieces(tail: &str, head: &str) -> bool {
    let digits = |s: &str| s.bytes().any(|b| b.is_ascii_digit() || b == b':');
    let hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
    (digits(tail) || hex(tail)) && (digits(head) || hex(head)) && (digits(tail) || digits(head))
}

/// Whether `joined`, read as it is written, has enough separators to write an address of one
/// host: three between the octets, or two colons. Two numbers side by side have neither.
fn could_write_address(joined: &str) -> bool {
    let count = |sep: fn(u8) -> bool| joined.bytes().filter(|b| sep(*b)).count();
    count(|b| matches!(b, b'.' | b'-' | b'_' | b',')) >= 3 || count(|b| b == b':') >= 2
}

/// Whether `s` is a date, or starts with one (`2026-12-24T05:00:00Z`).
fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    let digits = |r: Range<usize>| b.get(r).is_some_and(|d| d.iter().all(u8::is_ascii_digit));
    digits(0..4)
        && b.get(4) == Some(&b'-')
        && digits(5..7)
        && b.get(7) == Some(&b'-')
        && digits(8..10)
        && matches!(b.get(10), None | Some(b'T' | b't' | b' ' | b'_'))
}

/// Whether reading `joined` in every way can find more than looking at it as it is written:
/// it has something escaped, defanged, in another alphabet or cut by blanks, or a run of
/// base64 or hexadecimal long enough to hold a name stands across one of the `cuts`.
fn more_than_written(joined: &str, cuts: &[usize]) -> bool {
    let bytes = joined.as_bytes();
    let separator = |b: Option<&u8>| matches!(b, Some(b'.' | b'-' | b'_' | b':' | b'@'));
    let written = |(i, b): (usize, &u8)| match b {
        b'%' | b'\\' | b'&' | b'[' | b'(' | b'{' | 0 | b'\r' | b'\n' => true,
        b' ' | b'\t' => {
            i.checked_sub(1).is_some_and(|p| separator(bytes.get(p)))
                || separator(bytes.get(i.saturating_add(1)))
        }
        _ => !b.is_ascii(),
    };
    bytes.iter().enumerate().any(written)
        || bytes.windows(4).any(|w| w.eq_ignore_ascii_case(b"xn--"))
        || cuts.iter().any(|cut| encoded_across(bytes, *cut))
}

fn encoded_across(bytes: &[u8], cut: usize) -> bool {
    let letter = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_');
    let before = bytes
        .get(..cut)
        .map_or(0, |h| h.iter().rev().take_while(|b| letter(b)).count());
    let after = bytes
        .get(cut..)
        .map_or(0, |t| t.iter().take_while(|b| letter(b)).count());
    if before == 0 || after == 0 {
        return false;
    }
    let run = bytes
        .get(cut.saturating_sub(before)..cut.saturating_add(after))
        .unwrap_or_default();
    (run.len() >= JOINED_HEX && run.iter().all(u8::is_ascii_hexdigit))
        || (run.len() >= JOINED_BASE64
            && run.iter().any(u8::is_ascii_uppercase)
            && run.iter().any(u8::is_ascii_lowercase))
}

impl OpsecFilter {
    /// The filtered document. The input is not modified.
    pub fn apply(&self, doc: &Value) -> Value {
        let mut path = Vec::new();
        let mut joins = MAX_JOINED_BYTES;
        self.walk(doc, &mut path, false, &mut joins)
            .unwrap_or_else(|| Value::Object(Map::new()))
    }

    /// `joins` is what is left of [`MAX_JOINED_BYTES`] for this document.
    fn walk(
        &self,
        v: &Value,
        path: &mut Vec<String>,
        inside_allowed: bool,
        joins: &mut usize,
    ) -> Option<Value> {
        if !path.is_empty() && self.redact.iter().any(|p| matches(p, path)) {
            return match self.mode {
                RedactionMode::Remove => None,
                RedactionMode::Replace => Some(Value::String(REDACTED.to_owned())),
            };
        }
        let allowed_here = match &self.allow {
            None => true,
            Some(pats) => inside_allowed || pats.iter().any(|p| matches(p, path)),
        };
        if path.len() >= self.max_depth {
            return allowed_here.then(|| Value::String(REDACTED.to_owned()));
        }
        let visit = |path: &Vec<String>| {
            allowed_here
                || self
                    .allow
                    .as_ref()
                    .is_some_and(|pats| pats.iter().any(|p| could_match_below(p, path)))
        };
        match v {
            Value::Object(m) => {
                let mut out = Map::new();
                for (k, child) in m {
                    path.push(k.clone());
                    if visit(path)
                        && let Some(sub) = self.walk(child, path, allowed_here, joins)
                    {
                        out.insert(self.scrub(k), sub);
                    }
                    path.pop();
                }
                if !allowed_here && out.is_empty() {
                    return None;
                }
                self.rejoin(out.values_mut().collect(), joins);
                Some(Value::Object(out))
            }
            Value::Array(a) => {
                let mut out = Vec::with_capacity(a.len());
                for (i, child) in a.iter().enumerate() {
                    path.push(i.to_string());
                    if visit(path)
                        && let Some(sub) = self.walk(child, path, allowed_here, joins)
                    {
                        out.push(sub);
                    }
                    path.pop();
                }
                if !allowed_here && out.is_empty() {
                    return None;
                }
                self.rejoin(out.iter_mut().collect(), joins);
                Some(Value::Array(out))
            }
            Value::String(s) => allowed_here.then(|| Value::String(self.scrub(s))),
            other => allowed_here.then(|| other.clone()),
        }
    }

    /// Replaces sensor addresses and sensitive strings inside one string, in every spelling
    /// [`crate::spellings`] reads. What is past a bound of the reader is replaced as well.
    pub fn scrub(&self, s: &str) -> String {
        if self.sensor_networks.is_empty() && self.sensitive.is_empty() {
            return s.to_owned();
        }
        let read = Reading::read(s);
        let mut spans = read.unread;
        for reading in read.readings {
            let mut found = needle_spans(reading.text(), &self.sensitive);
            if !self.sensor_networks.is_empty() {
                found.extend(address_spans(reading.text(), &|a, prefix, form| {
                    self.holds_sensor(a, prefix, form)
                }));
            }
            spans.extend(found.into_iter().filter_map(|r| reading.origin(r)));
        }
        redact(s, spans, REDACTED).0
    }

    /// Where `joined` writes a name long enough to be cut between values, or a sensor address
    /// written as addresses usually are (two ordinary numbers side by side are no address):
    /// byte ranges of `joined`, and whether each is a name. `cuts` are where its parts meet.
    /// `look` says what could be cut there; a text that writes something in another way is
    /// read for both. `None` when the document's budget for joined values is spent.
    fn found_joined(
        &self,
        joined: &str,
        cuts: &[usize],
        look: Look,
        joins: &mut usize,
    ) -> Option<Vec<(Range<usize>, bool)>> {
        let full = more_than_written(joined, cuts);
        let addresses = look.addresses && could_write_address(joined);
        if !full && !look.names && !addresses {
            return Some(Vec::new());
        }
        let cost = joined
            .len()
            .saturating_mul(if full { FULL_READ_COST } else { 1 });
        let Some(left) = joins.checked_sub(cost) else {
            *joins = 0;
            return None;
        };
        *joins = left;
        let mut out = Vec::new();
        let readings = if full {
            Reading::all(joined)
        } else {
            vec![Reading::written(joined)]
        };
        for reading in readings {
            let mut found: Vec<(Range<usize>, bool)> = Vec::new();
            if full || look.names {
                let names = self.joined_names.spans(reading.text());
                found.extend(names.into_iter().map(|r| (r, true)));
            }
            if (full || addresses) && !self.sensor_networks.is_empty() {
                let addresses = address_spans(reading.text(), &|a, prefix, form| {
                    // A sensor host or a narrow network: a wide one holds what any few
                    // numbers spell.
                    form == Form::Plain
                        && prefix >= if a.is_ipv4() { 32 } else { 128 }
                        && self.holds_sensor(a, prefix, Form::Loose)
                });
                found.extend(addresses.into_iter().map(|r| (r, false)));
            }
            out.extend(
                found
                    .into_iter()
                    .filter_map(|(r, name)| reading.origin(r).map(|o| (o, name))),
            );
        }
        Some(out)
    }

    /// Cuts from `values` (those of one object or array) what a value cut between them shows.
    fn rejoin(&self, values: Vec<&mut Value>, joins: &mut usize) {
        if self.sensor_networks.is_empty() && self.joined_names.is_empty() {
            return;
        }
        let mut held: Vec<(&mut Value, Part)> = values
            .into_iter()
            .filter_map(|v| {
                let part = match v {
                    Value::String(s) => Part {
                        named: !is_date(s),
                        text: s.clone(),
                    },
                    Value::Number(n) => Part {
                        named: false,
                        text: n.to_string(),
                    },
                    _ => return None,
                };
                Some((v, part))
            })
            .collect();
        if held.len() < 2 {
            return;
        }
        let parts: Vec<&Part> = held.iter().map(|(_, p)| p).collect();
        let mut cuts: Vec<Vec<Range<usize>>> = vec![Vec::new(); parts.len()];
        let looked = self
            .cut_in_two(&parts, &mut cuts, joins)
            .and_then(|()| self.cut_in_more(&parts, &mut cuts, joins));
        for ((value, part), spans) in held.iter_mut().zip(cuts) {
            if looked.is_none() {
                // Not looked at to the end: none of them may leave.
                **value = Value::String(REDACTED.to_owned());
            } else if !spans.is_empty() {
                **value = Value::String(redact(&part.text, spans, REDACTED).0);
            }
        }
    }

    /// Values cut in two: the end of one part and the start of another, joined directly or
    /// by a dot. `None` when the budget is spent.
    fn cut_in_two(
        &self,
        parts: &[&Part],
        cuts: &mut [Vec<Range<usize>>],
        joins: &mut usize,
    ) -> Option<()> {
        let every = parts.len() <= SPLIT_ALL_PAIRS;
        let sensors = !self.sensor_networks.is_empty();
        for (i, a) in parts.iter().enumerate() {
            // Any two of a few parts, for addresses; else the neighbours on each side.
            let partners: Vec<usize> = if every && sensors {
                (0..parts.len()).filter(|j| *j != i).collect()
            } else {
                [i.checked_sub(1), i.checked_add(1)]
                    .into_iter()
                    .flatten()
                    .filter(|j| *j < parts.len())
                    .collect()
            };
            for j in partners {
                let Some(b) = parts.get(j) else {
                    continue;
                };
                let names =
                    i.abs_diff(j) == 1 && a.named && b.named && !self.joined_names.is_empty();
                if !(names || sensors) {
                    continue;
                }
                let (a_text, b_text) = (a.text.as_str(), b.text.as_str());
                let mut from = a_text.len().saturating_sub(SPLIT_PART);
                while !a_text.is_char_boundary(from) {
                    from = from.saturating_add(1);
                }
                let mut to = b_text.len().min(SPLIT_PART);
                while !b_text.is_char_boundary(to) {
                    to = to.saturating_sub(1);
                }
                let (Some(tail), Some(head)) = (a_text.get(from..), b_text.get(..to)) else {
                    continue;
                };
                if tail.is_empty() || head.is_empty() {
                    continue;
                }
                let look = Look {
                    names,
                    addresses: sensors && address_pieces(tail, head),
                };
                for separator in ["", "."] {
                    let joined = format!("{tail}{separator}{head}");
                    let second = tail.len().saturating_add(separator.len());
                    let across = self
                        .found_joined(&joined, &[tail.len()], look, joins)?
                        .into_iter()
                        .find(|(s, name)| {
                            (!name || names) && s.start < tail.len() && s.end > second
                        });
                    let Some((span, _)) = across else {
                        continue;
                    };
                    if let Some(c) = cuts.get_mut(i) {
                        c.push(from.saturating_add(span.start)..a_text.len());
                    }
                    if let Some(c) = cuts.get_mut(j) {
                        c.push(0..span.end.saturating_sub(second));
                    }
                    break;
                }
            }
        }
        Some(())
    }

    /// Values cut in three or more neighbouring parts (an address octet by octet): the parts
    /// a finding touches go whole. `None` when the budget is spent.
    fn cut_in_more(
        &self,
        parts: &[&Part],
        cuts: &mut [Vec<Range<usize>>],
        joins: &mut usize,
    ) -> Option<()> {
        for start in 0..parts.len() {
            for width in 3..=SPLIT_CHAIN {
                let Some(run) = parts.get(start..start.saturating_add(width)) else {
                    break;
                };
                let length: usize = run.iter().map(|p| p.text.len().saturating_add(1)).sum();
                if length > SPLIT_JOINED {
                    break;
                }
                // Names are only cut from texts, and an address has pieces in two of them.
                let numbered = run
                    .iter()
                    .filter(|p| p.text.bytes().any(|b| b.is_ascii_digit() || b == b':'))
                    .count();
                let look = Look {
                    names: !self.joined_names.is_empty() && run.iter().all(|p| p.named),
                    addresses: !self.sensor_networks.is_empty() && numbered >= 2,
                };
                // Without a sensor there is nothing to find across a number or a date.
                if self.sensor_networks.is_empty() && !look.names {
                    continue;
                }
                for separator in ["", "."] {
                    let texts: Vec<&str> = run.iter().map(|p| p.text.as_str()).collect();
                    let joined = texts.join(separator);
                    // Where each part stands in the joined text.
                    let mut at = 0usize;
                    let places: Vec<Range<usize>> = texts
                        .iter()
                        .map(|p| {
                            let place = at..at.saturating_add(p.len());
                            at = place.end.saturating_add(separator.len());
                            place
                        })
                        .collect();
                    let meet: Vec<usize> = places.iter().skip(1).map(|p| p.start).collect();
                    for (span, name) in self.found_joined(&joined, &meet, look, joins)? {
                        let touched: Vec<usize> = places
                            .iter()
                            .enumerate()
                            .filter(|(_, p)| p.start < span.end && span.start < p.end)
                            .map(|(k, _)| k)
                            .collect();
                        if touched.len() < 3
                            || (name
                                && touched
                                    .iter()
                                    .any(|k| !run.get(*k).is_some_and(|p| p.named)))
                        {
                            continue;
                        }
                        for k in touched {
                            let index = start.saturating_add(k);
                            if let (Some(c), Some(p)) = (cuts.get_mut(index), parts.get(index)) {
                                c.push(0..p.text.len());
                            }
                        }
                    }
                }
            }
        }
        Some(())
    }

    /// Whether the network `addr/prefix`, written as `form`, holds a sensor address.
    fn holds_sensor(&self, addr: IpAddr, prefix: u8, form: Form) -> bool {
        let host = if addr.is_ipv4() { 32 } else { 128 };
        if prefix >= host {
            return self.sensor_networks.iter().any(|n| {
                let net = n.net();
                n.contains(addr)
                    && form.counts(addr.is_ipv4(), net.prefix_len(), net.network() == addr)
            });
        }
        IpNet::new(addr, prefix).is_ok_and(|zone| {
            let zone = Cidr::new(zone);
            self.sensor_networks.iter().any(|n| n.overlaps(&zone))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event() -> Value {
        json!({
            "@timestamp": "2026-12-14T03:12:44.218Z",
            "source": {"ip": "198.18.0.57", "port": 51844},
            "destination": {"ip": "198.51.100.20", "port": 443},
            "url": {"full": "https://198.51.100.20:443/remote/x?h=fw-edge-02"},
            "http": {"request": {"headers": {"host": "[2001:db8::20]:443"}}},
            "rshoney": {
                "decoy": {"id": "dcy_7Q2", "persona": "fw-edge-02", "profile": "fortinet-fortigate@7.2.4"},
                "session": {"id": "ses_9KD"},
                "response": {"source": "replica"},
                "capture": {"pcap": "obj://captures/ses_9KD"},
                "attribution": {"vuln": ["CVE-2024-21762"]}
            }
        })
    }

    #[test]
    fn strict_default_removes_internals_and_sensor_addresses() {
        let mut p = OpsecPolicy::strict_default();
        p.sensor_networks = vec![
            Cidr::parse("198.51.100.0/24").unwrap(),
            Cidr::parse("2001:db8::/32").unwrap(),
        ];
        p.sensitive_strings = vec!["FW-EDGE-02".into()];
        let f = p.compile();
        let out = f.apply(&json!({"events": [event()]}));
        let s = serde_json::to_string(&out).unwrap();
        assert!(!s.contains("198.51.100.20"), "{s}");
        assert!(!s.contains("2001:db8::20"), "{s}");
        assert!(!s.contains("fw-edge-02"), "{s}");
        assert!(!s.contains("dcy_7Q2"));
        assert!(!s.contains("replica"));
        assert!(!s.contains("obj://"));
        assert!(s.contains("198.18.0.57"));
        assert!(s.contains("CVE-2024-21762"));
        assert!(s.contains("ses_9KD"));
        assert_eq!(out["events"][0]["destination"]["port"], 443);
        assert_eq!(
            out["events"][0]["url"]["full"],
            "https://[redacted]:443/remote/x?h=[redacted]"
        );
    }

    #[test]
    fn allow_list_keeps_only_listed_subtrees() {
        let mut p = OpsecPolicy::none();
        p.allow_fields = Some(vec!["source".into(), "rshoney.attribution.vuln".into()]);
        let out = p.compile().apply(&event());
        assert_eq!(
            out,
            json!({"source": {"ip": "198.18.0.57", "port": 51844}, "rshoney": {"attribution": {"vuln": ["CVE-2024-21762"]}}})
        );
    }

    #[test]
    fn replace_mode_and_wildcards() {
        let p = OpsecPolicy {
            redact_fields: vec!["events.*.rshoney.decoy".into()],
            mode: RedactionMode::Replace,
            ..OpsecPolicy::none()
        };
        let out = p.compile().apply(&json!({"events": [event()]}));
        assert_eq!(out["events"][0]["rshoney"]["decoy"], REDACTED);
    }

    #[test]
    fn a_sensor_is_found_in_base64_and_hexadecimal_text() {
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};

        let mut p = OpsecPolicy::none();
        p.sensor_networks = vec![Cidr::parse("198.51.100.10").unwrap()];
        p.sensitive_strings = vec!["edge-fw-01".into()];
        let f = p.compile();

        // An NTLM challenge names its server in UTF-16LE, after bytes that say nothing.
        let mut ntlm = b"NTLMSSP\0\x02\0\0\0\x14\0\x14\0\x38\0\0\0\x05\x82\x8a\xa2".to_vec();
        ntlm.extend("EDGE-FW-01".encode_utf16().flat_map(u16::to_le_bytes));
        let ntlm = STANDARD.encode(&ntlm);
        // The same inside a GSS-API wrapping, as `Negotiate` sends it.
        let mut spnego = b"\x60\x58\x06\x06\x2b\x06\x01\x05\x05\x02\xa0".to_vec();
        spnego.extend_from_slice(b"NTLMSSP\0\x01\0\0\0edge-fw-01");
        let basic = STANDARD.encode("admin:pw@198.51.100.10");
        let plain = STANDARD_NO_PAD.encode("\0edge-fw-01\0secret");
        for (text, expected) in [
            (format!("NTLM {ntlm}"), "NTLM [redacted]".to_owned()),
            (
                format!("WWW-Authenticate: Negotiate {}", STANDARD.encode(&spnego)),
                "WWW-Authenticate: Negotiate [redacted]".to_owned(),
            ),
            (format!("Basic {basic}"), "Basic [redacted]".to_owned()),
            (
                format!("AUTH PLAIN {plain}"),
                "AUTH PLAIN [redacted]".to_owned(),
            ),
            (format!("334 {basic}\r\n"), "334 [redacted]\r\n".to_owned()),
            // A message after a slash of a path is read from where it starts.
            (format!("/sso/{ntlm}"), "/sso/[redacted]".to_owned()),
            // Percent-encoded, as a query string carries it.
            (
                format!("h={}", basic.replace('=', "%3D")),
                "h=[redacted]".to_owned(),
            ),
            ("656467652d66772d3031".to_owned(), "[redacted]".to_owned()),
            (
                "data: 45 44 47 45 2D 46 57 2D 30 31.".to_owned(),
                "data: [redacted].".to_owned(),
            ),
            (
                "65:64:67:65:2d:66:77:2d:30:31".to_owned(),
                "[redacted]".to_owned(),
            ),
            (
                "0x3139382e35312e3130302e3130".to_owned(),
                "0x[redacted]".to_owned(),
            ),
        ] {
            assert_eq!(f.scrub(&text), expected, "{text}");
        }
        // Nothing protected inside: not a byte changes.
        for text in [
            format!("Basic {}", STANDARD.encode("admin:hunter2")),
            "d41d8cd98f00b204e9800998ecf8427e".to_owned(),
            "/remote/logincheck?session=QWxhZGRpbjpvcGVuIHNlc2FtZQ==".to_owned(),
            "de ad be ef 00 11".to_owned(),
        ] {
            assert_eq!(f.scrub(&text), text);
        }
    }

    #[test]
    fn a_sensor_is_found_however_its_address_or_name_is_written() {
        let mut p = OpsecPolicy::none();
        p.sensor_networks = vec![
            Cidr::parse("198.51.100.10").unwrap(),
            Cidr::parse("2001:db8::20").unwrap(),
        ];
        p.sensitive_strings = vec!["edge-fw-01".into()];
        let f = p.compile();
        for (text, expected) in [
            ("hxxp://198[.]51[.]100[.]10/x", "hxxp://[redacted]/x"),
            ("198(.)51[dot]100.10", "[redacted]"),
            ("ip-198-51-100-10.rev.example", "ip-[redacted].rev.example"),
            ("10.100.51.198.in-addr.arpa.", "[redacted]."),
            ("100.51.198.in-addr.arpa", "[redacted]"),
            ("to 3325256714 now", "to [redacted] now"),
            ("0xc633640a", "[redacted]"),
            ("030614662012", "[redacted]"),
            ("0306.063.0144.012", "[redacted]"),
            ("198%252E51%2E100%2e10", "[redacted]"),
            ("edge%2Dfw%2D01", "[redacted]"),
            ("EDGE-FW-01", "[redacted]"),
            ("[2001:DB8:0:0:0:0:0:20]:443", "[[redacted]]:443"),
            ("64:ff9b::c633:640a", "[redacted]"),
            // Escapes and terminators right before the first digit.
            ("%09198.51.100.10", "%09[redacted]"),
            ("\\u0027198.51.100.10\\u0027", "\\u0027[redacted]\\u0027"),
            ("\\x00198.51.100.10", "\\x00[redacted]"),
            ("198\\u002e51\\x2e100&#46;10", "[redacted]"),
            ("edge&#x2D;fw\\u002D01", "[redacted]"),
            ("198.51.100.\u{200b}10", "[redacted]"),
            ("\u{ff11}\u{ff19}\u{ff18}.51.100.10", "[redacted]"),
            // UTF-16LE, as a package shows bytes and as text.
            (
                "1\\x009\\x008\\x00.\\x005\\x001\\x00.\\x001\\x000\\x000\\x00.\\x001\\x000\\x00",
                "[redacted]\\x00",
            ),
            ("e\0d\0g\0e\0-\0f\0w\0-\0\x30\0\x31\0", "[redacted]\0"),
            // With a port or a prefix length.
            ("PORT 198,51,100,10,4,1", "PORT [redacted],4,1"),
            (
                "2001:db8::20.443 2001:db8::20:443",
                "[redacted].443 [redacted]:443",
            ),
            ("nmap 198.51.100.0/24", "nmap [redacted]"),
            ("2001:db8::/64", "[redacted]"),
        ] {
            assert_eq!(f.scrub(text), expected, "{text}");
        }
        // Numbers that are not a sensor's address stay, and so does everything around them.
        for text in [
            "3325256713 0755 0x1f 443 v1.2.3",
            "198-51-101-10 10.101.51.198.in-addr.arpa",
            "hxxp://203[.]0[.]113[.]7/%2F%zz",
            "2001:db8::21 51.198.in-addr.arpa",
            "198.51.0.0/16 198.51.101.0/24 198,51,100,10",
            "1\\x002\\x003 C:\\temp\\new \\u0041 &amp; \\x90\\x90",
        ] {
            assert_eq!(f.scrub(text), text);
        }
    }

    /// An address inside a protected name does not cut the name's redaction short.
    #[test]
    fn a_name_that_holds_an_address_goes_whole() {
        let mut p = OpsecPolicy::none();
        p.sensor_networks = vec![Cidr::parse("198.51.100.10").unwrap()];
        p.sensitive_strings = vec!["pop-198.51.100.10-paris".into()];
        let f = p.compile();
        assert_eq!(f.scrub("at POP-198.51.100.10-Paris."), "at [redacted].");
    }

    /// Under a wide network every version, size and digest is some address of it.
    #[test]
    fn a_wide_network_does_not_take_ordinary_text() {
        let wide = |nets: &[&str]| {
            let mut p = OpsecPolicy::none();
            p.sensor_networks = nets.iter().map(|n| Cidr::parse(n).unwrap()).collect();
            p.compile()
        };
        let f = wide(&["10.0.0.0/8", "fd00::/8"]);
        for text in [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "Windows 10.0.19045, build 10.5",
            "from 203.0.113.10 and 203-0-113-10.static.example.net",
            "sent 167772165 bytes at 0x0a0b0c0d",
            "md5 fd0c1a2b3c4d5e6f708192a3b4c5d6e7",
        ] {
            assert_eq!(f.scrub(text), text);
        }
        for (text, expected) in [
            (
                "10.5.6.7 ip-10-5-6-7.internal.example",
                "[redacted] ip-[redacted].internal.example",
            ),
            ("012.5.6.7 fd00:1::2", "[redacted] [redacted]"),
        ] {
            assert_eq!(f.scrub(text), expected, "{text}");
        }
        // A narrow one still counts, but not by its own address.
        let f = wide(&["10.0.0.0/24", "10.9.9.9"]);
        assert_eq!(
            f.scrub("NT 10.0; 10.5; 10.592137"),
            "NT 10.0; [redacted]; [redacted]"
        );
    }

    #[test]
    fn a_value_cut_between_fields_is_found() {
        let mut p = OpsecPolicy::none();
        p.sensor_networks = vec![Cidr::parse("198.51.100.10").unwrap()];
        p.sensitive_strings = vec!["edge-fw-01".into()];
        let f = p.compile();
        for (doc, expected) in [
            (
                json!({"a": "host 198.51.", "b": "100.10 up"}),
                json!({"a": "host [redacted]", "b": "[redacted] up"}),
            ),
            (
                json!(["name edge-", "fw-01 end"]),
                json!(["name [redacted]", "[redacted] end"]),
            ),
            (
                json!(["198", "51", "100", "10", "x"]),
                json!(["[redacted]", "[redacted]", "[redacted]", "[redacted]", "x"]),
            ),
            (
                json!({"octets": [198, 51, 100, 10]}),
                json!({"octets": ["[redacted]", "[redacted]", "[redacted]", "[redacted]"]}),
            ),
        ] {
            assert_eq!(f.apply(&doc), expected, "{doc}");
        }
        // Ordinary numbers and words side by side are left alone.
        let ordinary = json!({"counts": [198, 52, 100, 10], "a": "198.51.", "b": "101.10",
            "ports": ["443", "80", "22"], "words": ["edge", "of", "fw", "01"]});
        assert_eq!(f.apply(&ordinary), ordinary);
    }

    proptest::proptest! {
        /// A name cut anywhere into parts that stand side by side does not get out, not even
        /// in part.
        #[test]
        fn a_value_cut_into_parts_is_found(
            cuts in proptest::collection::btree_set(1usize..10, 1..5),
            before in 0usize..3,
            after in 0usize..3,
        ) {
            let name = "edge-fw-01";
            let mut p = OpsecPolicy::none();
            p.sensitive_strings = vec![name.into()];
            let mut parts = Vec::new();
            let mut at = 0;
            for cut in cuts.iter().copied().chain([name.len()]) {
                parts.push(&name[at..cut]);
                at = cut;
            }
            let mut values: Vec<Value> = (0..before).map(|_| json!("zz")).collect();
            values.extend(parts.iter().map(|part| json!(part)));
            values.extend((0..after).map(|_| json!("zz")));
            let out = p.compile().apply(&Value::Array(values));
            for (i, value) in out.as_array().unwrap().iter().enumerate() {
                let text = value.as_str().unwrap();
                if (before..before + parts.len()).contains(&i) {
                    proptest::prop_assert!(text.contains(REDACTED), "{parts:?}: {out}");
                } else {
                    proptest::prop_assert_eq!(text, "zz");
                }
            }
        }
    }

    /// Past the joined bytes a document may take, what was not looked at does not leave.
    #[test]
    fn past_the_joined_budget_the_values_are_replaced() {
        let mut p = OpsecPolicy::none();
        p.sensitive_strings = vec!["edge-fw-01".into()];
        let f = p.compile();
        let mut values = vec![json!("alpha"), json!("bravo"), json!(7)];
        let mut joins = 4;
        f.rejoin(values.iter_mut().collect(), &mut joins);
        assert_eq!(joins, 0);
        assert!(values.iter().all(|v| v == REDACTED), "{values:?}");
        // With room enough they stay as they are.
        let mut values = vec![json!("alpha"), json!("bravo"), json!(7)];
        let mut joins = MAX_JOINED_BYTES;
        f.rejoin(values.iter_mut().collect(), &mut joins);
        assert_eq!(values, [json!("alpha"), json!("bravo"), json!(7)]);
        assert!(joins < MAX_JOINED_BYTES);
    }

    #[test]
    fn what_is_past_a_bound_is_replaced() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        use std::io::Write as _;

        let mut p = OpsecPolicy::none();
        p.sensitive_strings = vec!["edge-fw-01".into()];
        let f = p.compile();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&vec![b'a'; crate::spellings::MAX_INFLATED + 1])
            .unwrap();
        let bomb = STANDARD.encode(gz.finish().unwrap());
        assert_eq!(
            f.scrub(&format!("body {bomb} end")),
            "body [redacted] end",
            "{}",
            bomb.len()
        );
        // More text than the readings may take: all of it.
        let big = "%2541 ".repeat(crate::spellings::MAX_DERIVED_BYTES / 5);
        assert_eq!(f.scrub(&big), REDACTED);
    }

    #[test]
    fn a_range_that_holds_a_sensor_is_cut() {
        let mut p = OpsecPolicy::none();
        p.sensor_networks = vec![
            Cidr::parse("198.51.100.10").unwrap(),
            Cidr::parse("2001:db8::20").unwrap(),
        ];
        let f = p.compile();
        for (text, expected) in [
            ("scan 198.51.100.1-20 now", "scan [redacted] now"),
            ("198.51.100.1-198.51.100.200", "[redacted]"),
            ("198.51.100.1 - 198.51.100.200", "[redacted]"),
            ("nmap 198.51.99-101.* -p 22", "nmap [redacted] -p 22"),
            ("nmap 198.51.100.*", "nmap [redacted]"),
            ("2001:db8::1-ff", "[redacted]"),
            ("2001:db8::1-2001:db8::ffff", "[redacted]"),
        ] {
            assert_eq!(f.scrub(text), expected, "{text}");
        }
        for text in [
            "198.51.100.11-20",
            "198.51.101.1-198.51.101.200",
            "version 4.2.1-20 of 1.2.3-4",
            "nmap *.*.*.*",
            "2001:db8::100-2001:db8::1ff",
        ] {
            assert_eq!(f.scrub(text), text);
        }
    }

    #[test]
    fn depth_is_bounded() {
        let mut v = json!("leaf");
        for _ in 0..100 {
            v = json!({ "a": v });
        }
        let out = OpsecPolicy::strict_default().compile().apply(&v);
        let s = serde_json::to_string(&out).unwrap();
        assert!(s.contains(REDACTED));
    }
}
