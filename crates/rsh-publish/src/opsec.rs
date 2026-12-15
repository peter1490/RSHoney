//! The opsec filter: runs on every document before it leaves the platform.
//!
//! docs/07 §5.4: the list of decoy addresses, personas and profiles is restricted, and a leaked
//! list ends the usefulness of every decoy on it. Outgoing alerts and events therefore lose the
//! fields that reveal decoy internals (decoy identifiers, personas, profiles, which source
//! answered, capture locations, the decoy's own address) and every occurrence of a sensor
//! address or of an operator-declared sensitive string anywhere in the document. A per-destination
//! field allow-list then keeps only what that destination needs.
//!
//! Path patterns are dotted: `rshoney.decoy`; `*` matches one key or array index; `**` matches
//! any number of segments (`**.rshoney.decoy` matches at any depth).

use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::net::Cidr;

/// Replacement for a redacted value or address.
pub const REDACTED: &str = "[redacted]";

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
        OpsecFilter {
            redact: self
                .redact_fields
                .iter()
                .map(|p| parse_pattern(p))
                .collect(),
            mode: self.mode,
            sensor_networks: self.sensor_networks.clone(),
            sensitive: self
                .sensitive_strings
                .iter()
                .filter(|s| s.len() >= 3)
                .map(|s| s.to_ascii_lowercase())
                .collect(),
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
    allow: Option<Vec<Vec<PSeg>>>,
    max_depth: usize,
}

impl OpsecFilter {
    /// The filtered document. The input is not modified.
    pub fn apply(&self, doc: &Value) -> Value {
        let mut path = Vec::new();
        self.walk(doc, &mut path, false)
            .unwrap_or_else(|| Value::Object(Map::new()))
    }

    fn walk(&self, v: &Value, path: &mut Vec<String>, inside_allowed: bool) -> Option<Value> {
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
                        && let Some(sub) = self.walk(child, path, allowed_here)
                    {
                        out.insert(self.scrub(k), sub);
                    }
                    path.pop();
                }
                if !allowed_here && out.is_empty() {
                    return None;
                }
                Some(Value::Object(out))
            }
            Value::Array(a) => {
                let mut out = Vec::with_capacity(a.len());
                for (i, child) in a.iter().enumerate() {
                    path.push(i.to_string());
                    if visit(path)
                        && let Some(sub) = self.walk(child, path, allowed_here)
                    {
                        out.push(sub);
                    }
                    path.pop();
                }
                if !allowed_here && out.is_empty() {
                    return None;
                }
                Some(Value::Array(out))
            }
            Value::String(s) => allowed_here.then(|| Value::String(self.scrub(s))),
            other => allowed_here.then(|| other.clone()),
        }
    }

    /// Replaces sensor addresses and sensitive strings inside one string.
    pub fn scrub(&self, s: &str) -> String {
        let mut out = if self.sensor_networks.is_empty() {
            s.to_owned()
        } else {
            self.scrub_addresses(s)
        };
        for needle in &self.sensitive {
            out = replace_ascii_ci(&out, needle, REDACTED);
        }
        out
    }

    fn scrub_addresses(&self, s: &str) -> String {
        // IPv4 candidates are runs of digits and dots; IPv6 candidates are runs of hex digits,
        // colons and dots containing at least two colons.
        let mut out = String::with_capacity(s.len());
        let bytes = s.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let is_v6 = |b: u8| b.is_ascii_hexdigit() || b == b':' || b == b'.';
            let Some(&b) = bytes.get(i) else { break };
            if is_v6(b) {
                let start = i;
                while bytes.get(i).is_some_and(|&b| is_v6(b)) {
                    i = i.saturating_add(1);
                }
                let run = s.get(start..i).unwrap_or("");
                out.push_str(&self.scrub_run(run));
            } else {
                // Copy one whole character.
                let ch_len = s
                    .get(i..)
                    .and_then(|t| t.chars().next())
                    .map(char::len_utf8)
                    .unwrap_or(1);
                out.push_str(s.get(i..i.saturating_add(ch_len)).unwrap_or(""));
                i = i.saturating_add(ch_len);
            }
        }
        out
    }

    fn scrub_run(&self, run: &str) -> String {
        let trimmed = run.trim_matches('.');
        if run.matches(':').count() >= 2 {
            if let Ok(a) = IpAddr::from_str(trimmed)
                && self.is_sensor(a)
            {
                return run.replace(trimmed, REDACTED);
            }
            return run.to_owned();
        }
        // Possibly "a.b.c.d" or "a.b.c.d:port" or hex words; check every dotted-quad inside.
        let mut out = String::with_capacity(run.len());
        let mut rest = run;
        while !rest.is_empty() {
            let cut = rest.find(':').unwrap_or(rest.len());
            let (piece, tail) = rest.split_at(cut);
            let t = piece.trim_matches('.');
            match IpAddr::from_str(t) {
                Ok(a) if self.is_sensor(a) => out.push_str(&piece.replace(t, REDACTED)),
                _ => out.push_str(piece),
            }
            match tail.strip_prefix(':') {
                Some(t2) => {
                    out.push(':');
                    rest = t2;
                }
                None => rest = tail,
            }
        }
        out
    }

    fn is_sensor(&self, a: IpAddr) -> bool {
        self.sensor_networks.iter().any(|n| n.contains(a))
    }
}

fn replace_ascii_ci(hay: &str, needle_lower: &str, with: &str) -> String {
    if needle_lower.is_empty() {
        return hay.to_owned();
    }
    let lower = hay.to_ascii_lowercase();
    if !lower.contains(needle_lower) {
        return hay.to_owned();
    }
    let mut out = String::with_capacity(hay.len());
    let mut last = 0usize;
    for (idx, _) in lower.match_indices(needle_lower) {
        if idx < last {
            continue;
        }
        out.push_str(hay.get(last..idx).unwrap_or(""));
        out.push_str(with);
        last = idx.saturating_add(needle_lower.len());
    }
    out.push_str(hay.get(last..).unwrap_or(""));
    out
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
