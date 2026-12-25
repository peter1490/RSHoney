//! Network intrusion-detection alerts (docs/06 §4.3, source 2).
//!
//! The IDS runs on a mirror of decoy traffic and writes JSON alert records, one per line, in
//! the widely used "EVE" layout (`event_type: alert`, an `alert` object with `gid`,
//! `signature_id`, `rev`, `signature`, `category`, `severity`, `metadata`, optional
//! `references`; flow addresses at top level; an optional `http` object). The field names
//! are documented in `SIGNATURES.md` and checked against records of Suricata 7.0.10 and
//! 8.0.8 (`tests/fixtures/captured-suricata`).
//!
//! [`IdsMapping`] turns rule metadata and reference fields into vulnerability identifiers and
//! ATT&CK techniques. [`IdsAlertIndex`] joins alerts to observations by flow and time.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::combine::{Contribution, SourceKind};
use crate::library::{normalize_vuln_id, valid_technique};
use crate::observation::ConnectionFacts;
use crate::stage::Stage;

/// One IDS alert.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct IdsAlert {
    /// Alert time, ms since the epoch, when the record had a parseable timestamp.
    pub ts_ms: Option<u64>,
    /// Sensor flow identifier.
    pub flow_id: Option<u64>,
    /// Source address as reported by the sensor (either side of the flow).
    pub src_ip: Option<IpAddr>,
    /// Source port.
    pub src_port: Option<u16>,
    /// Destination address.
    pub dest_ip: Option<IpAddr>,
    /// Destination port.
    pub dest_port: Option<u16>,
    /// Transport, lower case.
    pub proto: Option<String>,
    /// Generator identifier.
    pub gid: u64,
    /// Rule identifier.
    pub sid: u64,
    /// Rule revision.
    pub rev: u64,
    /// Rule message.
    pub message: String,
    /// Rule class-type description.
    pub category: Option<String>,
    /// Rule priority (1 = highest).
    pub severity: Option<u64>,
    /// Rule metadata, key → values.
    pub metadata: BTreeMap<String, Vec<String>>,
    /// Rule references as `type,value` (`cve,2021-44228`, `url,example.org/x`).
    pub references: Vec<String>,
    /// HTTP request target, when the sensor logged one.
    pub http_url: Option<String>,
    /// HTTP method, when logged.
    pub http_method: Option<String>,
}

/// Why an alert record was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdsError {
    /// Record larger than the configured limit.
    #[error("alert record is {0} bytes, the limit is {1}")]
    TooLarge(usize, usize),
    /// Not JSON.
    #[error("alert record is not valid JSON: {0}")]
    Json(String),
    /// JSON but not an alert record.
    #[error("alert record is missing `{0}`")]
    Missing(&'static str),
}

/// Largest single alert record accepted by [`IdsAlert::from_eve_json`].
pub const MAX_ALERT_RECORD_BYTES: usize = 256 * 1024;

fn as_u64(v: Option<&Value>) -> Option<u64> {
    match v? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn as_str(v: Option<&Value>) -> Option<String> {
    v?.as_str().map(str::to_owned)
}

fn strings(v: Option<&Value>, max: usize) -> Vec<String> {
    match v {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .take(max)
            .filter_map(|x| match x {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                Value::Object(o) => {
                    // `{type: cve, value: 2021-44228}` style references.
                    let t = o.get("type").and_then(Value::as_str)?;
                    let val = o.get("value").and_then(Value::as_str)?;
                    Some(format!("{t},{val}"))
                }
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

impl IdsAlert {
    /// Parses one EVE JSON record. Returns `Ok(None)` for records that are not alerts.
    pub fn from_eve_json(record: &[u8]) -> Result<Option<IdsAlert>, IdsError> {
        if record.len() > MAX_ALERT_RECORD_BYTES {
            return Err(IdsError::TooLarge(record.len(), MAX_ALERT_RECORD_BYTES));
        }
        let v: Value = serde_json::from_slice(record).map_err(|e| IdsError::Json(e.to_string()))?;
        let Some(obj) = v.as_object() else {
            return Err(IdsError::Json("top level is not an object".into()));
        };
        if let Some(t) = obj.get("event_type").and_then(Value::as_str)
            && t != "alert"
        {
            return Ok(None);
        }
        let alert = obj.get("alert").ok_or(IdsError::Missing("alert"))?;
        let sid =
            as_u64(alert.get("signature_id")).ok_or(IdsError::Missing("alert.signature_id"))?;
        let mut metadata = BTreeMap::new();
        if let Some(Value::Object(m)) = alert.get("metadata") {
            for (k, val) in m.iter().take(64) {
                metadata.insert(k.clone(), strings(Some(val), 64));
            }
        }
        let mut references = strings(alert.get("references"), 64);
        references.extend(strings(alert.get("reference"), 64));
        let http = obj.get("http");
        Ok(Some(IdsAlert {
            ts_ms: obj
                .get("timestamp")
                .and_then(Value::as_str)
                .and_then(parse_timestamp_ms),
            flow_id: as_u64(obj.get("flow_id")),
            src_ip: as_str(obj.get("src_ip")).and_then(|s| s.parse().ok()),
            src_port: as_u64(obj.get("src_port")).and_then(|p| u16::try_from(p).ok()),
            dest_ip: as_str(obj.get("dest_ip")).and_then(|s| s.parse().ok()),
            dest_port: as_u64(obj.get("dest_port")).and_then(|p| u16::try_from(p).ok()),
            proto: as_str(obj.get("proto")).map(|p| p.to_ascii_lowercase()),
            gid: as_u64(alert.get("gid")).unwrap_or(1),
            sid,
            rev: as_u64(alert.get("rev")).unwrap_or(0),
            message: as_str(alert.get("signature")).unwrap_or_default(),
            category: as_str(alert.get("category")),
            severity: as_u64(alert.get("severity")),
            metadata,
            references,
            http_url: http.and_then(|h| as_str(h.get("url"))),
            http_method: http.and_then(|h| as_str(h.get("http_method"))),
        }))
    }

    /// Parses newline-delimited records, skipping non-alerts. Returns alerts and per-line
    /// errors (1-based line numbers). At most `max_records` lines are read.
    pub fn parse_eve_lines(
        text: &[u8],
        max_records: usize,
    ) -> (Vec<IdsAlert>, Vec<(usize, IdsError)>) {
        let mut alerts = Vec::new();
        let mut errors = Vec::new();
        for (i, line) in text.split(|b| *b == b'\n').take(max_records).enumerate() {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            match IdsAlert::from_eve_json(line) {
                Ok(Some(a)) => alerts.push(a),
                Ok(None) => {}
                Err(e) => errors.push((i + 1, e)),
            }
        }
        (alerts, errors)
    }

    /// `gid:sid:rev`.
    pub fn rule_label(&self) -> String {
        format!("{}:{}:{}", self.gid, self.sid, self.rev)
    }
}

/// Parses `YYYY-MM-DDTHH:MM:SS[.frac](Z|±HHMM|±HH:MM)` into ms since the epoch.
pub fn parse_timestamp_ms(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let part = b.get(r)?;
        if part.is_empty() || !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(part).ok()?.parse().ok()
    };
    let year = num(0..4)?;
    let month = num(5..7)?;
    let day = num(8..10)?;
    let hour = num(11..13)?;
    let min = num(14..16)?;
    let sec = num(17..19)?;
    if b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || !matches!(b.get(10), Some(b'T' | b' '))
        || b.get(13) != Some(&b':')
        || b.get(16) != Some(&b':')
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 60
    {
        return None;
    }
    let mut i = 19usize;
    let mut millis: i64 = 0;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) && i - start < 9 {
            i += 1;
        }
        let frac = b.get(start..i)?;
        let mut ms = 0i64;
        for k in 0..3 {
            ms = ms * 10 + frac.get(k).map_or(0, |d| i64::from(d - b'0'));
        }
        millis = ms;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    let offset_s: i64 = match b.get(i) {
        None | Some(b'Z' | b'z') => 0,
        Some(sign @ (b'+' | b'-')) => {
            let hh = num(i + 1..i + 3)?;
            let mm = if b.get(i + 3) == Some(&b':') {
                num(i + 4..i + 6)?
            } else {
                num(i + 3..i + 5)?
            };
            let o = hh * 3600 + mm * 60;
            if *sign == b'+' { o } else { -o }
        }
        _ => return None,
    };
    // Days from civil (proleptic Gregorian).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hour * 3600 + min * 60 + sec - offset_s;
    let ms = secs.checked_mul(1000)?.checked_add(millis)?;
    u64::try_from(ms).ok()
}

/// How alert fields map to identifiers. Every key is configurable; the defaults follow the
/// metadata conventions of the Emerging Threats open rules and the reference URLs a sensor
/// builds from its `reference.config`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IdsMapping {
    /// Metadata keys whose values are vulnerability identifiers.
    pub vuln_metadata_keys: Vec<String>,
    /// Metadata keys whose values are ATT&CK technique identifiers.
    pub technique_metadata_keys: Vec<String>,
    /// Reference types whose values are CVE identifiers (`cve,2021-44228`).
    pub cve_reference_types: Vec<String>,
    /// Parts of reference URLs after which a CVE identifier follows. Suricata 8 writes each
    /// reference as a URL built from its `reference.config`, not as `type,value`.
    pub cve_reference_urls: Vec<String>,
    /// Also extract CVE identifiers from the rule message.
    pub extract_from_message: bool,
    /// Confidence when the identifier comes from metadata or references.
    pub structured_confidence: f64,
    /// Confidence when it comes only from the message text.
    pub message_confidence: f64,
    /// Confidence of an alert that names no vulnerability (technique or bare alert).
    pub unlabelled_confidence: f64,
    /// Stage per rule (`"gid:sid"` or `"sid"`).
    pub stage_by_rule: BTreeMap<String, Stage>,
    /// Stage per category string.
    pub stage_by_category: BTreeMap<String, Stage>,
    /// Rules ignored entirely (`"gid:sid"` or `"sid"`).
    pub ignore_rules: Vec<String>,
}

impl Default for IdsMapping {
    fn default() -> Self {
        Self {
            vuln_metadata_keys: vec!["cve".into()],
            technique_metadata_keys: vec!["mitre_technique_id".into()],
            cve_reference_types: vec!["cve".into()],
            cve_reference_urls: [
                "cvename.cgi?name=",
                "cvedetails.com/cve/",
                "cve.org/cverecord?id=",
                "nvd.nist.gov/vuln/detail/",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
            extract_from_message: true,
            structured_confidence: crate::defaults::IDS_STRUCTURED_CONFIDENCE,
            message_confidence: crate::defaults::IDS_MESSAGE_CONFIDENCE,
            unlabelled_confidence: crate::defaults::IDS_UNLABELLED_CONFIDENCE,
            stage_by_rule: BTreeMap::new(),
            stage_by_category: BTreeMap::new(),
            ignore_rules: Vec::new(),
        }
    }
}

/// Most identifiers taken from one value.
const MAX_CVES_PER_VALUE: usize = 16;

/// Every `year-number` pair of a value that is known to hold CVE identifiers, as
/// `CVE-YYYY-NNNN`. Public rules write them in many ways: `CVE_2021_44228`, `cve_2018_12636`,
/// `2017-9798`, `CAN-2001-0540`, `CVE_2014-7169`, and several in one value
/// (`CVE_2021_25296_CVE_2021_25297`).
fn cve_values(value: &str) -> Vec<String> {
    let b = value.as_bytes();
    let digits = |from: usize| -> usize {
        b.get(from..)
            .map_or(0, |r| r.iter().take_while(|c| c.is_ascii_digit()).count())
    };
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < b.len() && out.len() < MAX_CVES_PER_VALUE {
        let year_len = digits(i);
        if year_len == 0 {
            i += 1;
            continue;
        }
        let sep = i + year_len;
        let number = sep + 1;
        let number_len = digits(number);
        if year_len == 4
            && matches!(b.get(sep), Some(b'-' | b'_'))
            && (4..=12).contains(&number_len)
            && let (Some(y), Some(n)) = (b.get(i..sep), b.get(number..number + number_len))
            && (y.starts_with(b"19") || y.starts_with(b"20"))
        {
            let id = format!(
                "CVE-{}-{}",
                String::from_utf8_lossy(y),
                String::from_utf8_lossy(n)
            );
            if !out.contains(&id) {
                out.push(id);
            }
            i = number + number_len;
        } else {
            i += year_len;
        }
    }
    out
}

/// Extracts `CVE-YYYY-NNNN` identifiers from free text.
pub(crate) fn cves_in_text(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let b = text.as_bytes();
    let mut i = 0usize;
    while i + 3 < b.len() && out.len() < 16 {
        let is_cve = b
            .get(i..i + 3)
            .is_some_and(|w| w.eq_ignore_ascii_case(b"CVE"))
            && (i == 0 || !b.get(i - 1).is_some_and(u8::is_ascii_alphanumeric));
        if !is_cve {
            i += 1;
            continue;
        }
        let mut j = i + 3;
        let mut parts: Vec<String> = Vec::new();
        while parts.len() < 2 && matches!(b.get(j), Some(b'-' | b'_' | b' ')) {
            j += 1;
            let start = j;
            while b.get(j).is_some_and(u8::is_ascii_digit) && j - start < 8 {
                j += 1;
            }
            if j == start {
                break;
            }
            parts.push(String::from_utf8_lossy(b.get(start..j).unwrap_or(&[])).into_owned());
        }
        if parts.len() == 2 && !b.get(j).is_some_and(u8::is_ascii_alphanumeric) {
            let n = normalize_vuln_id(&format!("CVE-{}", parts.join("-")));
            if n.starts_with("CVE-") && n.len() >= 13 && !out.contains(&n) {
                out.push(n);
            }
        }
        i = j.max(i + 1);
    }
    out
}

impl IdsMapping {
    fn rule_listed(list: &[String], a: &IdsAlert) -> bool {
        let full = format!("{}:{}", a.gid, a.sid);
        let sid = a.sid.to_string();
        list.iter().any(|x| *x == full || *x == sid)
    }

    /// The CVE identifiers one reference names: `type,value` with a CVE type, or a URL of one
    /// of `cve_reference_urls`.
    fn reference_cves(&self, reference: &str) -> Vec<String> {
        if let Some((kind, value)) = reference.split_once(',')
            && self
                .cve_reference_types
                .iter()
                .any(|t| t.eq_ignore_ascii_case(kind.trim()))
        {
            let cves = cve_values(value);
            return if cves.is_empty() {
                vec![normalize_vuln_id(value.trim())]
            } else {
                cves
            };
        }
        let lower = reference.to_ascii_lowercase();
        for part in &self.cve_reference_urls {
            if part.is_empty() {
                continue;
            }
            if let Some(at) = lower.find(&part.to_ascii_lowercase())
                && let Some(rest) = lower.get(at.saturating_add(part.len())..)
            {
                return cve_values(rest);
            }
        }
        Vec::new()
    }

    /// Turns an alert into a contribution, or `None` when the rule is ignored.
    pub fn contribution(&self, a: &IdsAlert) -> Option<Contribution> {
        if Self::rule_listed(&self.ignore_rules, a) {
            return None;
        }
        let mut structured: Vec<String> = Vec::new();
        let add = |list: &mut Vec<String>, id: String| {
            if !id.is_empty() && !list.contains(&id) {
                list.push(id);
            }
        };
        for key in &self.vuln_metadata_keys {
            for v in a.metadata.get(key).map(Vec::as_slice).unwrap_or(&[]) {
                let cves = cve_values(v);
                if cves.is_empty() {
                    add(&mut structured, normalize_vuln_id(v));
                } else {
                    for id in cves {
                        add(&mut structured, id);
                    }
                }
            }
        }
        let mut refs = Vec::new();
        for r in &a.references {
            let values = self.reference_cves(r);
            if values.is_empty() {
                if !r.trim().is_empty() && !refs.contains(r) {
                    refs.push(r.clone());
                }
            } else {
                for id in values {
                    add(&mut structured, id);
                }
            }
        }
        let from_message = if self.extract_from_message {
            cves_in_text(&a.message)
        } else {
            Vec::new()
        };
        let mut techniques = Vec::new();
        for key in &self.technique_metadata_keys {
            for t in a.metadata.get(key).map(Vec::as_slice).unwrap_or(&[]) {
                let t = t.trim().to_ascii_uppercase();
                if valid_technique(&t) && !techniques.contains(&t) {
                    techniques.push(t);
                }
            }
        }
        let (vulns, confidence, basis) = if !structured.is_empty() {
            let mut v = structured;
            for m in from_message {
                if !v.contains(&m) {
                    v.push(m);
                }
            }
            (v, self.structured_confidence, "rule metadata or references")
        } else if !from_message.is_empty() {
            (from_message, self.message_confidence, "rule message text")
        } else {
            (
                Vec::new(),
                self.unlabelled_confidence,
                "no vulnerability named",
            )
        };
        let mut c = Contribution::new(SourceKind::Ids, a.rule_label(), confidence);
        c.title = Some(a.message.clone()).filter(|m| !m.is_empty());
        c.vulns = vulns;
        c.techniques = techniques;
        c.references = refs;
        c.stage = self
            .stage_by_rule
            .get(&format!("{}:{}", a.gid, a.sid))
            .or_else(|| self.stage_by_rule.get(&a.sid.to_string()))
            .or_else(|| {
                a.category
                    .as_ref()
                    .and_then(|cat| self.stage_by_category.get(cat))
            })
            .copied();
        c.evidence.push(format!(
            "IDS rule {} \"{}\" (identifiers from {basis})",
            a.rule_label(),
            a.message
        ));
        Some(c)
    }
}

/// Canonical flow key: the two endpoints in a fixed order, so alerts in either direction
/// match.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct FlowKey {
    a: (IpAddr, u16),
    b: (IpAddr, u16),
}

impl FlowKey {
    fn new(x: (IpAddr, u16), y: (IpAddr, u16)) -> Self {
        if x <= y {
            Self { a: x, b: y }
        } else {
            Self { a: y, b: x }
        }
    }
}

/// Bounded index of recent alerts, joined to observations by flow and time.
#[derive(Clone, Debug)]
pub struct IdsAlertIndex {
    by_flow: HashMap<FlowKey, VecDeque<IdsAlert>>,
    order: VecDeque<FlowKey>,
    len: usize,
    capacity: usize,
    window_ms: u64,
    per_flow: usize,
}

impl IdsAlertIndex {
    /// An index holding at most `capacity` alerts, matching alerts within `window_ms` of an
    /// observation.
    pub fn new(capacity: usize, window_ms: u64) -> Self {
        Self {
            by_flow: HashMap::new(),
            order: VecDeque::new(),
            len: 0,
            capacity: capacity.max(1),
            window_ms,
            per_flow: 64,
        }
    }

    /// Alerts held.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the index is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Adds an alert; alerts without both endpoints are dropped. The oldest alert is evicted
    /// when full.
    pub fn insert(&mut self, alert: IdsAlert) -> bool {
        let (Some(si), Some(sp), Some(di), Some(dp)) =
            (alert.src_ip, alert.src_port, alert.dest_ip, alert.dest_port)
        else {
            return false;
        };
        let key = FlowKey::new((si, sp), (di, dp));
        while self.len >= self.capacity {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if let Some(q) = self.by_flow.get_mut(&old) {
                if q.pop_front().is_some() {
                    self.len = self.len.saturating_sub(1);
                }
                if q.is_empty() {
                    self.by_flow.remove(&old);
                }
            }
        }
        let q = self.by_flow.entry(key.clone()).or_default();
        if q.len() >= self.per_flow {
            q.pop_front();
            self.len = self.len.saturating_sub(1);
        }
        q.push_back(alert);
        self.order.push_back(key);
        self.len = self.len.saturating_add(1);
        true
    }

    /// Alerts on the same flow within the window; when both the alert and the observation
    /// carry an HTTP target, they must be equal.
    pub fn matching(
        &self,
        conn: &ConnectionFacts,
        http_target: Option<&[u8]>,
        ts_ms: u64,
        max: usize,
    ) -> Vec<IdsAlert> {
        let (Some(si), Some(sp), Some(di), Some(dp)) =
            (conn.src_ip, conn.src_port, conn.dst_ip, conn.dst_port)
        else {
            return Vec::new();
        };
        let key = FlowKey::new((si, sp), (di, dp));
        let Some(q) = self.by_flow.get(&key) else {
            return Vec::new();
        };
        q.iter()
            .filter(|a| a.ts_ms.is_none_or(|t| t.abs_diff(ts_ms) <= self.window_ms))
            .filter(|a| match (&a.http_url, http_target) {
                (Some(u), Some(t)) => u.as_bytes() == t,
                _ => true,
            })
            .filter(|a| match (&a.proto, &conn.transport) {
                (Some(p), Some(t)) => p.eq_ignore_ascii_case(t),
                _ => true,
            })
            .take(max)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        assert_eq!(parse_timestamp_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_timestamp_ms("1970-01-01T01:00:00.250+0100"),
            Some(250)
        );
        assert_eq!(
            parse_timestamp_ms("2000-03-01T00:00:00.000000+00:00"),
            Some(951_868_800_000)
        );
        assert_eq!(parse_timestamp_ms("2000-13-01T00:00:00Z"), None);
        assert_eq!(parse_timestamp_ms("garbage"), None);
        assert_eq!(parse_timestamp_ms("1969-12-31T23:59:59Z"), None);
    }

    #[test]
    fn cve_extraction() {
        assert_eq!(
            cves_in_text("EXPLOIT thing (CVE-2021-44228) and cve_2022_1234x CVE-2023-12345"),
            vec!["CVE-2021-44228".to_owned(), "CVE-2023-12345".to_owned()]
        );
        assert!(cves_in_text("XCVE-2021-1234").is_empty());
    }

    #[test]
    fn cve_values_of_rule_fields() {
        for (value, want) in [
            ("CVE_2021_44228", vec!["CVE-2021-44228"]),
            ("cve_2018_12636", vec!["CVE-2018-12636"]),
            ("2017_9798", vec!["CVE-2017-9798"]),
            ("CAN-2001-0540", vec!["CVE-2001-0540"]),
            ("CVE_2014-7169", vec!["CVE-2014-7169"]),
            (
                "CVE_2021_25296_CVE_2021_25297",
                vec!["CVE-2021-25296", "CVE-2021-25297"],
            ),
            ("2021-1234, 2021-1234", vec!["CVE-2021-1234"]),
            ("12021-1234", vec![]),
            ("2021-12", vec![]),
            ("3000-1234", vec![]),
            ("GHSA-abcd-efgh", vec![]),
            ("", vec![]),
        ] {
            assert_eq!(cve_values(value), want, "{value}");
        }
    }
}
