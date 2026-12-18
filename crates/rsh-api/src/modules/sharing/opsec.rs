//! Operational security of what leaves the organisation (docs/07 §5.4): no decoy address,
//! sensor identity or internal host name in a feed, a report or a disclosure package unless
//! the request asks for it explicitly and the caller's role allows it.
//!
//! * [`OpsecInventory`] (port) says what is sensitive: decoy and sensor addresses, identifiers
//!   and names, persona host names, internal DNS suffixes. The default,
//!   [`FleetOpsecInventory`], reads the fleet module's decoy, sensor and persona repositories
//!   and adds what the operator declares, so a development setup is protected by default.
//! * [`OpsecFilter`] scrubs text and JSON: sensitive strings, platform identifiers (`dcy_…`,
//!   `sns_…`, `prs_…`), addresses inside decoy networks or internal ranges, and host names
//!   under an internal suffix become `[redacted]`. It mirrors `rsh_publish::opsec`'s
//!   `scrub` behaviour (sensor networks and sensitive strings anywhere, keys included).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use parking_lot::RwLock;
use rsh_base::BoxFuture;
use rsh_core::fleet::{Decoy, Sensor};
use rsh_core::persona::Persona;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::net::{Cidr, is_internal_ip};
use crate::app::Ctx;
use crate::authz::Permission;
use crate::error::ApiError;
use crate::modules::shared::Stored;
use crate::store::Repository;

/// Replacement text of a redacted value.
pub const REDACTED: &str = "[redacted]";

/// Permission a caller needs to keep decoy internals in outbound material (`include_internals`).
/// The matrix has no row for it yet: the deception engineers and administrators who own the
/// catalog (docs/07 §5.4) hold it.
pub const INTERNALS_PERMISSION: Permission = Permission::DeceptionManage;

/// Most items of each list in a snapshot (bounded memory).
pub const MAX_SNAPSHOT_ITEMS: usize = 100_000;

/// Special-use and conventional internal DNS suffixes, always treated as internal.
pub const BUILTIN_INTERNAL_SUFFIXES: &[&str] = &[
    "internal",
    "intranet",
    "corp",
    "lan",
    "local",
    "localdomain",
    "home.arpa",
    "localhost",
];

/// Identifier prefixes of platform objects whose identifiers reveal the deployment.
pub const SENSITIVE_ID_PREFIXES: &[&str] = &["dcy_", "sns_", "prs_"];

/// What is sensitive, at one instant.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpsecSnapshot {
    /// Decoy and sensor networks (addresses are host networks).
    #[serde(default)]
    pub networks: Vec<Cidr>,
    /// Strings that never leave: decoy and sensor names and identifiers, persona host names.
    #[serde(default)]
    pub strings: Vec<String>,
    /// Internal DNS suffixes (`corp.example.com`): any host name under one is internal.
    #[serde(default)]
    pub internal_suffixes: Vec<String>,
}

/// Says what is sensitive (implemented over the fleet inventory and the operator's
/// declarations; in production by the state store behind the fleet module).
pub trait OpsecInventory: Send + Sync + 'static {
    /// The current snapshot.
    fn snapshot(&self) -> BoxFuture<'_, Result<OpsecSnapshot, String>>;
}

/// The default inventory: the fleet module's decoys, sensors and personas, plus declarations.
pub struct FleetOpsecInventory {
    decoys: Arc<dyn Repository<Stored<Decoy>>>,
    sensors: Arc<dyn Repository<Stored<Sensor>>>,
    personas: Arc<dyn Repository<Stored<Persona>>>,
    /// Operator declarations (internal suffixes, extra names and networks).
    pub declared: RwLock<OpsecSnapshot>,
}

impl FleetOpsecInventory {
    /// An inventory over the fleet repositories.
    pub fn new(
        decoys: Arc<dyn Repository<Stored<Decoy>>>,
        sensors: Arc<dyn Repository<Stored<Sensor>>>,
        personas: Arc<dyn Repository<Stored<Persona>>>,
    ) -> Self {
        Self {
            decoys,
            sensors,
            personas,
            declared: RwLock::new(OpsecSnapshot::default()),
        }
    }
}

fn push_name(set: &mut BTreeSet<String>, s: &str) {
    let t = s.trim();
    if t.chars().count() >= 3 && t.len() <= 255 {
        set.insert(t.to_owned());
    }
}

impl OpsecInventory for FleetOpsecInventory {
    fn snapshot(&self) -> BoxFuture<'_, Result<OpsecSnapshot, String>> {
        Box::pin(async move {
            let mut nets = BTreeSet::new();
            let mut strings = BTreeSet::new();
            let decoys = self
                .decoys
                .scan(MAX_SNAPSHOT_ITEMS)
                .await
                .map_err(|e| e.to_string())?;
            for (_, d) in decoys {
                let d = &d.value.spec;
                nets.extend(d.addresses.iter().map(|a| Cidr::host(*a)));
                push_name(&mut strings, &d.id.to_string());
                if let Some(n) = &d.name {
                    push_name(&mut strings, n);
                }
            }
            let sensors = self
                .sensors
                .scan(MAX_SNAPSHOT_ITEMS)
                .await
                .map_err(|e| e.to_string())?;
            for (_, s) in sensors {
                let s = &s.value.spec;
                nets.extend(s.addresses.iter().map(|a| Cidr::host(*a)));
                push_name(&mut strings, &s.id.to_string());
                push_name(&mut strings, &s.name);
            }
            let personas = self
                .personas
                .scan(MAX_SNAPSHOT_ITEMS)
                .await
                .map_err(|e| e.to_string())?;
            for (_, p) in personas {
                let h = &p.value.spec.host;
                push_name(&mut strings, &h.hostname);
                for n in [&h.fqdn, &h.netbios_name, &h.dns_domain, &h.netbios_domain]
                    .into_iter()
                    .flatten()
                {
                    push_name(&mut strings, n);
                }
            }
            let declared = self.declared.read().clone();
            nets.extend(declared.networks);
            for s in &declared.strings {
                push_name(&mut strings, s);
            }
            Ok(OpsecSnapshot {
                networks: nets.into_iter().take(MAX_SNAPSHOT_ITEMS).collect(),
                strings: strings.into_iter().take(MAX_SNAPSHOT_ITEMS).collect(),
                internal_suffixes: declared.internal_suffixes,
            })
        })
    }
}

/// A fixed inventory (tests, deployments that declare everything in configuration).
#[derive(Default)]
pub struct StaticOpsecInventory(pub RwLock<OpsecSnapshot>);

impl OpsecInventory for StaticOpsecInventory {
    fn snapshot(&self) -> BoxFuture<'_, Result<OpsecSnapshot, String>> {
        Box::pin(async move { Ok(self.0.read().clone()) })
    }
}

/// Scrubs text and documents.
#[derive(Clone, Debug)]
pub struct OpsecFilter {
    networks: Vec<Cidr>,
    /// Lower-cased (ASCII) needles, longest first.
    strings: Vec<Vec<u8>>,
    suffixes: Vec<String>,
}

/// Most nesting scrubbed in a document; deeper content is replaced.
pub const MAX_DEPTH: usize = 64;

fn normalise_suffix(s: &str) -> Option<String> {
    let t = s.trim().trim_matches('.').to_ascii_lowercase();
    (!t.is_empty() && t.len() <= 253).then_some(t)
}

impl OpsecFilter {
    /// The filter of a snapshot.
    pub fn new(s: &OpsecSnapshot) -> Self {
        let mut strings: Vec<Vec<u8>> = s
            .strings
            .iter()
            .filter(|x| x.trim().chars().count() >= 3)
            .map(|x| x.trim().to_ascii_lowercase().into_bytes())
            .collect();
        strings.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        strings.dedup();
        let mut suffixes: Vec<String> = BUILTIN_INTERNAL_SUFFIXES
            .iter()
            .map(|s| (*s).to_owned())
            .chain(
                s.internal_suffixes
                    .iter()
                    .filter_map(|x| normalise_suffix(x)),
            )
            .collect();
        suffixes.sort();
        suffixes.dedup();
        Self {
            networks: s.networks.clone(),
            strings,
            suffixes,
        }
    }

    /// Whether `ip` is a decoy or sensor address.
    pub fn is_decoy_ip(&self, ip: IpAddr) -> bool {
        self.networks.iter().any(|n| n.contains(ip))
    }

    /// Whether `net` touches a decoy or sensor address.
    pub fn touches_decoy_net(&self, net: &Cidr) -> bool {
        self.networks.iter().any(|n| n.overlaps(net))
    }

    /// Whether a host name (canonical, lower case) is internal: under an internal suffix, or a
    /// sensitive name.
    pub fn is_internal_name(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() {
            return false;
        }
        let under = self.suffixes.iter().any(|s| {
            h == *s
                || (h.len() > s.len()
                    && h.ends_with(s.as_str())
                    && h.as_bytes()
                        .get(h.len().saturating_sub(s.len()).saturating_sub(1))
                        == Some(&b'.'))
        });
        under || self.strings.iter().any(|n| n.as_slice() == h.as_bytes())
    }

    /// Whether a name is a parent of (or equal to) an internal suffix or sensitive name:
    /// publishing it would cover internal names.
    pub fn covers_internal_name(&self, domain: &str) -> bool {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() {
            return false;
        }
        let covers = |name: &str| {
            name == d
                || (name.len() > d.len()
                    && name.ends_with(d.as_str())
                    && name
                        .as_bytes()
                        .get(name.len().saturating_sub(d.len()).saturating_sub(1))
                        == Some(&b'.'))
        };
        self.suffixes.iter().any(|s| covers(s))
            || self
                .strings
                .iter()
                .filter_map(|n| std::str::from_utf8(n).ok())
                .filter(|n| n.contains('.'))
                .any(covers)
    }

    /// Whether `text` holds anything the filter would redact.
    pub fn is_sensitive(&self, text: &str) -> bool {
        self.scrub(text).1 > 0
    }

    /// Scrubs `text`; returns the result and the number of redactions.
    pub fn scrub(&self, text: &str) -> (String, u32) {
        let (step1, n1) = self.scrub_strings(text);
        let (step2, n2) = self.scrub_tokens(&step1);
        (step2, n1.saturating_add(n2))
    }

    fn scrub_strings(&self, text: &str) -> (String, u32) {
        if self.strings.is_empty() {
            return (text.to_owned(), 0);
        }
        let lower = text.to_ascii_lowercase();
        let hay = lower.as_bytes();
        let src = text.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(src.len());
        let mut count = 0u32;
        let mut i = 0usize;
        'outer: while i < hay.len() {
            for needle in &self.strings {
                if let Some(end) = i.checked_add(needle.len())
                    && hay.get(i..end) == Some(needle.as_slice())
                {
                    out.extend_from_slice(REDACTED.as_bytes());
                    count = count.saturating_add(1);
                    i = end;
                    continue 'outer;
                }
            }
            if let Some(b) = src.get(i) {
                out.push(*b);
            }
            i = i.saturating_add(1);
        }
        // Needles are whole UTF-8 sequences matched byte for byte, so cuts fall on boundaries.
        (String::from_utf8_lossy(&out).into_owned(), count)
    }

    fn token_is_sensitive(&self, token: &str) -> bool {
        let lower = token.to_ascii_lowercase();
        for p in SENSITIVE_ID_PREFIXES {
            if let Some(rest) = lower.strip_prefix(p)
                && rest.len() == 26
                && rest.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return true;
            }
        }
        if let Some(ip) = parse_ip_token(token)
            && (self.is_decoy_ip(ip) || is_internal_ip(ip))
        {
            return true;
        }
        lower.contains('.')
            && lower
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            && self.is_internal_name(&lower)
    }

    fn scrub_tokens(&self, text: &str) -> (String, u32) {
        let mut out = String::with_capacity(text.len());
        let mut count = 0u32;
        let mut token = String::new();
        let flush = |token: &mut String, out: &mut String, count: &mut u32| {
            if token.is_empty() {
                return;
            }
            let start = token
                .find(|c: char| !matches!(c, '.' | ':' | '-' | '_' | '[' | ']'))
                .unwrap_or(token.len());
            let end = token
                .rfind(|c: char| !matches!(c, '.' | ':' | '-' | '_' | '[' | ']'))
                .map(|i| i.saturating_add(1))
                .unwrap_or(start)
                .max(start);
            let core = token.get(start..end).unwrap_or("");
            if !core.is_empty() && self.token_is_sensitive(core) {
                out.push_str(token.get(..start).unwrap_or(""));
                out.push_str(REDACTED);
                out.push_str(token.get(end..).unwrap_or(""));
                *count = count.saturating_add(1);
            } else {
                out.push_str(token);
            }
            token.clear();
        };
        for c in text.chars() {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_' | '[' | ']' | '%') {
                token.push(c);
            } else {
                flush(&mut token, &mut out, &mut count);
                out.push(c);
            }
        }
        flush(&mut token, &mut out, &mut count);
        (out, count)
    }

    /// Scrubs every string (and key) of a document; returns it and the number of redactions.
    pub fn scrub_json(&self, v: &Value) -> (Value, u32) {
        let mut n = 0u32;
        let out = self.scrub_value(v, 0, &mut n);
        (out, n)
    }

    fn scrub_value(&self, v: &Value, depth: usize, n: &mut u32) -> Value {
        if depth >= MAX_DEPTH {
            *n = n.saturating_add(1);
            return Value::String(REDACTED.to_owned());
        }
        match v {
            Value::String(s) => {
                let (t, k) = self.scrub(s);
                *n = n.saturating_add(k);
                Value::String(t)
            }
            Value::Array(a) => Value::Array(
                a.iter()
                    .map(|x| self.scrub_value(x, depth.saturating_add(1), n))
                    .collect(),
            ),
            Value::Object(o) => {
                let mut m = Map::new();
                for (k, x) in o {
                    let (key, kn) = self.scrub(k);
                    *n = n.saturating_add(kn);
                    m.insert(key, self.scrub_value(x, depth.saturating_add(1), n));
                }
                Value::Object(m)
            }
            other => other.clone(),
        }
    }
}

/// Parses an address token: `a.b.c.d`, `a.b.c.d:port`, `x::y`, `[x::y]:port`, `fe80::1%eth0`.
pub fn parse_ip_token(token: &str) -> Option<IpAddr> {
    if token.len() > 64 {
        return None;
    }
    let t = token.trim_start_matches('[');
    let t = match t.split_once(']') {
        Some((inner, _)) => inner,
        None => t,
    };
    let t = t.split('%').next().unwrap_or(t);
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Some(ip);
    }
    // `a.b.c.d:port`
    if let Some((host, port)) = t.rsplit_once(':')
        && !host.contains(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return host.parse::<IpAddr>().ok();
    }
    None
}

/// The filter for this request: the inventory's snapshot.
pub async fn filter_for(ctx: &Ctx) -> Result<OpsecFilter, ApiError> {
    let inv = ctx.port::<dyn OpsecInventory>()?;
    let snap = inv.snapshot().await.map_err(|e| {
        tracing::error!(error = %e, "opsec inventory unavailable");
        ApiError::unavailable()
    })?;
    Ok(OpsecFilter::new(&snap))
}

/// Checks an `include_internals` request: allowed only when the caller holds
/// [`INTERNALS_PERMISSION`] (the refusal is audited).
pub async fn authorise_internals(ctx: &Ctx, include: bool) -> Result<(), ApiError> {
    if include {
        ctx.require(INTERNALS_PERMISSION).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter() -> OpsecFilter {
        OpsecFilter::new(&OpsecSnapshot {
            networks: vec!["198.51.100.10".parse().unwrap()],
            strings: vec!["FS-PARIS-01".into(), "vpn.decoy-brand.example".into()],
            internal_suffixes: vec!["corp.example.com".into()],
        })
    }

    #[test]
    fn scrubs_what_must_not_leave() {
        let f = filter();
        let (t, n) = f.scrub(
            "Decoy 198.51.100.10:443 (fs-paris-01, host app01.corp.example.com.) \
             sensor sns_0kf8x2c7m3t9q4v6w1y5z8b2nd saw 203.0.113.7 from 10.1.2.3 and fe80::1%eth0",
        );
        assert_eq!(n, 6, "{t}");
        assert!(!t.contains("198.51.100.10"), "{t}");
        assert!(!t.to_lowercase().contains("fs-paris-01"), "{t}");
        assert!(!t.contains("app01.corp"), "{t}");
        assert!(!t.contains("sns_"), "{t}");
        assert!(!t.contains("10.1.2.3"), "{t}");
        assert!(!t.contains("fe80"), "{t}");
        assert!(t.contains("203.0.113.7"), "attacker addresses stay: {t}");
        assert!(t.ends_with("[redacted]"), "{t}");
    }

    #[test]
    fn names_and_parents() {
        let f = filter();
        assert!(f.is_internal_name("x.internal"));
        assert!(f.is_internal_name("vpn.decoy-brand.example"));
        assert!(!f.is_internal_name("evil.example.net"));
        assert!(f.covers_internal_name("example.com"));
        assert!(f.covers_internal_name("decoy-brand.example"));
        assert!(!f.covers_internal_name("example.net"));
        assert!(!f.covers_internal_name("corp.example.org"));
    }

    #[test]
    fn json_keys_and_depth() {
        let f = filter();
        let doc = serde_json::json!({"FS-PARIS-01": {"ip": "198.51.100.10"}, "ok": [1, "a"]});
        let (v, n) = f.scrub_json(&doc);
        assert_eq!(n, 2);
        assert!(v.get("[redacted]").is_some());
        let mut deep = serde_json::json!("x");
        for _ in 0..100 {
            deep = serde_json::json!([deep]);
        }
        let (_, n) = f.scrub_json(&deep);
        assert_eq!(n, 1);
    }

    #[test]
    fn non_ascii_survives() {
        let f = filter();
        let (t, _) = f.scrub("héllo FS-PARIS-01 — ünïcode");
        assert_eq!(t, "héllo [redacted] — ünïcode");
    }
}
