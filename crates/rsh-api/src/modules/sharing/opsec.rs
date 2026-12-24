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
//!   `scrub` behaviour (sensor networks and sensitive strings anywhere, keys included), and
//!   both read a text through [`rsh_publish::spellings`], so that defanging, percent
//!   encoding, reverse names and numeric forms do not get a protected value out. Base64 in
//!   the URL alphabet or broken into lines, encodings inside one another and gzip bodies are
//!   read too; in a document, so is a name or decoy address cut in two between two strings of
//!   one object or array.

use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use std::ops::Range;
use std::sync::Arc;

use parking_lot::RwLock;
use rsh_base::BoxFuture;
use rsh_core::fleet::{Decoy, Sensor};
use rsh_core::persona::Persona;
use rsh_publish::spellings::{Reading, address_spans, needle_spans, redact};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::encoded::{self, DECODE_BUDGET, DEPTH};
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
/// Bytes of two strings looked at where they meet (more when a protected name is longer).
const SPLIT_WINDOW: usize = 64;
/// Up to this many strings of one object or array are joined every way, more only side by
/// side.
const SPLIT_ALL_PAIRS: usize = 24;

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

    /// Scrubs `text`; returns the result and the number of redactions. The text is also read
    /// with its escaping undone, protected addresses are recognised in their unusual forms
    /// ([`rsh_publish::spellings`]) and what it carries encoded is decoded; what is found
    /// any way is cut from the original.
    pub fn scrub(&self, text: &str) -> (String, u32) {
        redact(text, self.spans(text), REDACTED)
    }

    /// The bytes of `text` that must not leave.
    fn spans(&self, text: &str) -> Vec<Range<usize>> {
        let readings = Reading::all(text);
        let mut spans = Vec::new();
        for reading in &readings {
            let found = self.plain_spans(reading.text());
            spans.extend(found.into_iter().filter_map(|r| reading.origin(r)));
        }
        let mut budget = DECODE_BUDGET;
        spans.extend(self.encoded_spans(text, &readings, DEPTH, &mut budget));
        spans
    }

    /// What stands in `read` as it is.
    fn plain_spans(&self, read: &str) -> Vec<Range<usize>> {
        let mut found = needle_spans(read, &self.strings);
        found.extend(self.token_spans(read));
        if !self.networks.is_empty() {
            found.extend(address_spans(read, &|address, prefix, form| {
                Cidr::new(address, prefix).is_some_and(|net| {
                    self.networks.iter().any(|n| {
                        n.overlaps(&net)
                            && form.counts(address.is_ipv4(), n.prefix(), n.addr() == address)
                    })
                })
            }));
        }
        found
    }

    /// The encoded stretches and gzip bodies of `text` that hold something protected, `depth`
    /// encodings deep. What is past a bound counts as protected.
    fn encoded_spans(
        &self,
        text: &str,
        readings: &[Reading],
        depth: usize,
        budget: &mut usize,
    ) -> Vec<Range<usize>> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for reading in readings {
            for stretch in encoded::stretches(reading.text()) {
                let Some(origin) = reading.origin(stretch.range) else {
                    continue;
                };
                if !seen.insert((origin.start, origin.end, stretch.bytes.clone())) {
                    continue;
                }
                let held = match budget.checked_sub(stretch.bytes.len()) {
                    Some(left) => {
                        *budget = left;
                        self.holds(&stretch.bytes, depth, budget)
                    }
                    None => true,
                };
                if held {
                    out.push(origin);
                }
            }
        }
        for (range, content) in encoded::gzip_bodies(text) {
            if content.is_ok_and(|c| !self.holds(&c, depth, budget)) {
                continue;
            }
            out.push(range);
        }
        out
    }

    /// Whether decoded `bytes` hold something protected.
    fn holds(&self, bytes: &[u8], depth: usize, budget: &mut usize) -> bool {
        let inflated;
        let bytes = match encoded::inflate(bytes) {
            None => bytes,
            Some(Ok((content, _))) => {
                inflated = content;
                inflated.as_slice()
            }
            Some(Err(encoded::TooLarge)) => return true,
        };
        let text = String::from_utf8_lossy(bytes);
        let readings = Reading::all(&text);
        if readings
            .iter()
            .any(|r| !self.plain_spans(r.text()).is_empty())
        {
            return true;
        }
        match depth.checked_sub(1) {
            Some(deeper) => !self
                .encoded_spans(&text, &readings, deeper, budget)
                .is_empty(),
            None => false,
        }
    }

    /// The bytes of `a` and of `b` that a configured name or a decoy address takes when it is
    /// cut in two between them, as they stand or with a dot between.
    fn split_spans(&self, a: &str, b: &str) -> Option<(Range<usize>, Range<usize>)> {
        let width = self
            .strings
            .iter()
            .map(Vec::len)
            .max()
            .unwrap_or(0)
            .max(SPLIT_WINDOW);
        let mut from = a.len().saturating_sub(width);
        while !a.is_char_boundary(from) {
            from = from.saturating_add(1);
        }
        let mut to = b.len().min(width);
        while !b.is_char_boundary(to) {
            to = to.saturating_sub(1);
        }
        let (tail, head) = (a.get(from..)?, b.get(..to)?);
        if tail.is_empty() || head.is_empty() {
            return None;
        }
        for separator in ["", "."] {
            let joined = format!("{tail}{separator}{head}");
            let second = tail.len().saturating_add(separator.len());
            for reading in Reading::all(&joined) {
                let read = reading.text();
                // Only what is declared: two ordinary numbers side by side are no address.
                let mut found = needle_spans(read, &self.strings);
                if !self.networks.is_empty() {
                    found.extend(address_spans(read, &|address, prefix, _| {
                        prefix == if address.is_ipv4() { 32 } else { 128 }
                            && self.is_decoy_ip(address)
                    }));
                }
                for span in found.into_iter().filter_map(|r| reading.origin(r)) {
                    if span.start < tail.len() && span.end > second {
                        return Some((
                            from.saturating_add(span.start)..a.len(),
                            0..span.end.saturating_sub(second),
                        ));
                    }
                }
            }
        }
        None
    }

    /// The spans of each string of `strings`, those of values cut in two between them
    /// included.
    fn sibling_spans(&self, strings: &[&str]) -> Vec<Vec<Range<usize>>> {
        let mut spans: Vec<Vec<Range<usize>>> = strings.iter().map(|s| self.spans(s)).collect();
        let every = strings.len() <= SPLIT_ALL_PAIRS;
        for (i, a) in strings.iter().enumerate() {
            for (j, b) in strings.iter().enumerate() {
                if i == j || !(every || i.abs_diff(j) == 1) {
                    continue;
                }
                if let Some((in_a, in_b)) = self.split_spans(a, b) {
                    if let Some(s) = spans.get_mut(i) {
                        s.push(in_a);
                    }
                    if let Some(s) = spans.get_mut(j) {
                        s.push(in_b);
                    }
                }
            }
        }
        spans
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

    /// The sensitive addresses, names and identifiers that stand as words of `text`.
    fn token_spans(&self, text: &str) -> Vec<Range<usize>> {
        let part_of_a_word = |c: char| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_' | '[' | ']' | '%')
        };
        let mut out = Vec::new();
        let mut start = None;
        for (i, c) in text
            .char_indices()
            .chain(std::iter::once((text.len(), ' ')))
        {
            if part_of_a_word(c) {
                start.get_or_insert(i);
            } else if let Some(from) = start.take() {
                self.spans_in_token(from, text.get(from..i).unwrap_or_default(), &mut out);
            }
        }
        out
    }

    fn spans_in_token(&self, at: usize, token: &str, out: &mut Vec<Range<usize>>) {
        let edge = |c: char| matches!(c, '.' | ':' | '-' | '_' | '[' | ']');
        let start = token.find(|c| !edge(c)).unwrap_or(token.len());
        let end = token
            .rfind(|c| !edge(c))
            .map_or(start, |i| i.saturating_add(1))
            .max(start);
        let core = token.get(start..end).unwrap_or_default();
        if core.is_empty() {
            return;
        }
        if self.token_is_sensitive(core) {
            out.push(at.saturating_add(start)..at.saturating_add(end));
            return;
        }
        // Dotted addresses and internal names glued to other text in one word
        // (`10.0.0.1-10.0.0.9`, `tcp:10.0.0.1`, `%2F10.0.0.1`).
        let bytes = token.as_bytes();
        // A percent escape ends whatever is before it and is no part of what follows.
        let escape = |i: usize| {
            bytes.get(i) == Some(&b'%')
                && [1usize, 2].iter().all(|n| {
                    i.checked_add(*n)
                        .and_then(|k| bytes.get(k))
                        .is_some_and(u8::is_ascii_hexdigit)
                })
        };
        let mut piece = |from: usize, to: usize| {
            let core = token.get(from..to).unwrap_or_default().trim_matches('.');
            let hit = !core.is_empty()
                && (self.token_is_sensitive(core)
                    || core
                        .split(['-', '_'])
                        .any(|p| p.parse::<IpAddr>().is_ok() && self.token_is_sensitive(p)));
            if hit {
                out.push(at.saturating_add(from)..at.saturating_add(to));
            }
        };
        let mut from = 0usize;
        let mut i = 0usize;
        // Words hold ASCII only (see `token_spans`).
        while let Some(&b) = bytes.get(i) {
            let cut = if escape(i) {
                3
            } else {
                usize::from(matches!(b, b':' | b'%' | b'[' | b']'))
            };
            if cut > 0 {
                piece(from, i);
                i = i.saturating_add(cut);
                from = i;
            } else {
                i = i.saturating_add(1);
            }
        }
        piece(from, bytes.len());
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
        let cut = |text: &str, spans: Vec<Range<usize>>, n: &mut u32| {
            let (out, k) = redact(text, spans, REDACTED);
            *n = n.saturating_add(k);
            out
        };
        match v {
            Value::String(s) => {
                let spans = self.spans(s);
                Value::String(cut(s, spans, n))
            }
            Value::Array(a) => {
                let strings: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
                let mut spans = self.sibling_spans(&strings).into_iter();
                Value::Array(
                    a.iter()
                        .map(|x| match x {
                            Value::String(s) => {
                                Value::String(cut(s, spans.next().unwrap_or_default(), n))
                            }
                            x => self.scrub_value(x, depth.saturating_add(1), n),
                        })
                        .collect(),
                )
            }
            Value::Object(o) => {
                // Keys and string values, a key before its value.
                let strings: Vec<&str> = o
                    .iter()
                    .flat_map(|(k, x)| std::iter::once(k.as_str()).chain(x.as_str()))
                    .collect();
                let mut spans = self.sibling_spans(&strings).into_iter();
                let mut m = Map::new();
                for (k, x) in o {
                    let key = cut(k, spans.next().unwrap_or_default(), n);
                    let value = match x {
                        Value::String(s) => {
                            Value::String(cut(s, spans.next().unwrap_or_default(), n))
                        }
                        x => self.scrub_value(x, depth.saturating_add(1), n),
                    };
                    m.insert(key, value);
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
    use std::net::{Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;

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

    /// Text of an attacker holds the decoy's address in many forms, glued to other text.
    #[test]
    fn scrubs_addresses_and_names_glued_to_other_text() {
        let f = filter();
        for t in [
            "u=http%3A%2F%2F198.51.100.10%2Fx",
            "%2F198.51.100.10",
            "198.51.100.10-198.51.100.20",
            "ip-198.51.100.10",
            "user:198.51.100.10",
            "tcp:198.51.100.10:443",
            "x_198.51.100.10_y",
            "::ffff:198.51.100.10",
            "https%3A%2F%2F10.20.30.40%2F",
            "a.corp.example.com:443",
            "%2F%2Fa.corp.example.com",
        ] {
            let (o, n) = f.scrub(t);
            assert!(n > 0, "{t} -> {o}");
            for gone in ["198.51.100.10", "10.20.30.40", "corp.example.com"] {
                assert!(!o.contains(gone), "{t} -> {o}");
            }
        }
        for t in [
            "http%3A%2F%2F203.0.113.7%2Fx",
            "203.0.113.7-203.0.113.9",
            "%zz:%4",
            "a:b:c",
        ] {
            assert_eq!(f.scrub(t), (t.to_owned(), 0));
        }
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

    fn gzip(content: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(content).unwrap();
        e.finish().unwrap()
    }

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    fn url64(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    fn wrapped(text: &str, at: usize) -> String {
        text.as_bytes()
            .chunks(at)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n")
    }

    /// Each way of carrying `secret` that the filter reads.
    fn carried(secret: &str) -> Vec<(&'static str, String)> {
        let around = format!("??>the host is {secret} ok>>?");
        let zipped = gzip(around.as_bytes());
        vec![
            ("url base64", url64(around.as_bytes())),
            ("line-broken base64", wrapped(&b64(around.as_bytes()), 7)),
            (
                "line-broken url base64",
                wrapped(&url64(around.as_bytes()), 11),
            ),
            ("base64 twice", b64(b64(around.as_bytes()).as_bytes())),
            (
                "base64 three times",
                b64(b64(b64(around.as_bytes()).as_bytes()).as_bytes()),
            ),
            ("base64 of hex", b64(hex::encode(&around).as_bytes())),
            ("hex of base64", hex::encode(b64(around.as_bytes()))),
            (
                "url base64 of url base64",
                url64(url64(around.as_bytes()).as_bytes()),
            ),
            ("gzip in base64", b64(&zipped)),
            ("gzip in url base64", url64(&zipped)),
            ("gzip in hex", hex::encode(&zipped)),
            (
                "gzip as a lossless text",
                super::super::ports::lossless_text(&zipped),
            ),
            (
                "gzip percent-encoded",
                zipped.iter().map(|b| format!("%{b:02x}")).collect(),
            ),
            (
                "base64 in gzip in base64",
                b64(&gzip(b64(around.as_bytes()).as_bytes())),
            ),
        ]
    }

    #[test]
    fn encodings_inside_encodings_and_gzip_bodies_do_not_get_a_value_out() {
        let f = filter();
        for secret in ["FS-PARIS-01", "198.51.100.10", "vpn.decoy-brand.example"] {
            for (how, text) in carried(secret) {
                let input = format!("data: {text} .");
                let (out, n) = f.scrub(&input);
                assert!(n > 0 && !out.contains(&text), "{secret} {how}: {out}");
            }
        }
        // The same carriers of something harmless stay as they are.
        for (how, text) in carried("nothing-to-hide") {
            let input = format!("data: {text} .");
            assert_eq!(f.scrub(&input), (input.clone(), 0), "{how}");
        }
    }

    #[test]
    fn an_escaped_range_over_a_protected_address_is_withheld() {
        // Read as a URL: a blank, then `3.0.113.7-203.0.113.9`, which spans `198.51.100.10`.
        let (out, n) = filter().scrub("%203.0.113.7-203.0.113.9");
        assert_eq!((out.as_str(), n), ("%20[redacted]", 1));
    }

    #[test]
    fn a_body_past_the_bounds_is_cut_rather_than_let_through() {
        let f = filter();
        let bomb = b64(&gzip(&vec![
            b'a';
            crate::modules::sharing::encoded::MAX_INFLATED
                + 1
        ]));
        let (out, n) = f.scrub(&bomb);
        assert_eq!((out.as_str(), n), (REDACTED, 1));
    }

    #[test]
    fn values_split_over_two_fields_do_not_get_out() {
        let f = filter();
        for doc in [
            serde_json::json!({"a": "host FS-PAR", "b": "IS-01 up"}),
            serde_json::json!({"z": "host FS-PAR", "a": "IS-01 up"}),
            serde_json::json!({"host": "vpn", "domain": "decoy-brand.example"}),
            serde_json::json!(["see 198.51.100.", "10 now"]),
            serde_json::json!(["see 198.51.100", "10 now"]),
            serde_json::json!({"net": "198.51", "host": "100.10"}),
            serde_json::json!({"rows": [{"first": "198[.]51[.]100", "last": "10"}]}),
            serde_json::json!({"198.51.100": "10"}),
        ] {
            let (out, n) = f.scrub_json(&doc);
            assert!(n >= 2, "{doc} -> {out}");
        }
        for doc in [
            serde_json::json!({"major": "10", "minor": "1.2.3"}),
            serde_json::json!(["198.51.100", "11"]),
            serde_json::json!({"a": "FS-PAR", "b": "IS-02"}),
        ] {
            assert_eq!(f.scrub_json(&doc), (doc.clone(), 0));
        }
    }

    #[test]
    fn non_ascii_survives() {
        let f = filter();
        let (t, _) = f.scrub("héllo FS-PARIS-01 — ünïcode");
        assert_eq!(t, "héllo [redacted] — ünïcode");
    }

    /// The ways an IPv4 address gets written, each as (the whole text, the part of it that
    /// gives the address away).
    fn v4_spellings(address: Ipv4Addr) -> Vec<(String, String)> {
        let [a, b, c, d] = address.octets();
        let n = u32::from(address);
        let dotted = address.to_string();
        let same = |s: String| (s.clone(), s);
        let in_a = |whole: String, part: &str| (whole, part.to_owned());
        let defanged = format!("{a}[.]{b}[.]{c}[.]{d}");
        let dashed = format!("{a}-{b}-{c}-{d}");
        let escaped: String = dotted.bytes().map(|x| format!("%{x:02X}")).collect();
        let wide: String = dotted.chars().map(|c| format!("{c}\\x00")).collect();
        let wide_part = wide.strip_suffix("\\x00").unwrap_or_default().to_owned();
        let mut out = vec![
            same(dotted.clone()),
            in_a(format!("%00{dotted}%00"), &dotted),
            in_a(format!("%0d%0a{dotted}"), &dotted),
            in_a(format!("\\u0027{dotted}\\u0027"), &dotted),
            in_a(format!("\\x00{dotted}\\x04"), &dotted),
            in_a(format!("\\n{dotted}\\r\\n"), &dotted),
            same(format!("{a}\\u002e{b}\\x2E{c}%u002e{d}")),
            same(format!("{a}&#46;{b}&#x2E;{c}&period;{d}")),
            same(format!("{a}.\u{200b}{b}.{c}\u{2060}.{d}")),
            in_a(wide, &wide_part),
            in_a(
                format!("PORT {a},{b},{c},{d},4,1"),
                &format!("{a},{b},{c},{d}"),
            ),
            same(format!("{a}.{b}.{c}.0/24")),
            same(format!("{a}[.]{b}.{c}.{d}")),
            same(defanged.clone()),
            same(format!("{a}(.){b}(.){c}(.){d}")),
            same(format!("{a}[dot]{b}[DOT]{c}{{dot}}{d}")),
            same(format!("{a} [.] {b}[ . ]{c}[.]{d}")),
            in_a(format!("hxxp://{defanged}/x"), &defanged),
            in_a(format!("{dashed}.rev.example.net"), &dashed),
            in_a(format!("host-{dashed}"), &dashed),
            in_a(
                format!("ec2-{a}_{b}_{c}_{d}.example.net"),
                &format!("{a}_{b}_{c}_{d}"),
            ),
            same(format!("{d}.{c}.{b}.{a}.in-addr.arpa")),
            same(format!("{d}.{c}.{b}.{a}.IN-ADDR.ARPA")),
            same(format!("{c}.{b}.{a}.in-addr.arpa")),
            in_a(
                format!("{d}.{c}.{b}.{a}.zen.example.net"),
                &format!("{d}.{c}.{b}.{a}"),
            ),
            same(format!("0{a:o}.0{b:o}.0{c:o}.0{d:o}")),
            same(format!("0x{a:02x}.0x{b:02x}.0x{c:02x}.0x{d:02x}")),
            same(format!("0X{a:02X}.0X{b:02X}.0X{c:02X}.0X{d:02X}")),
            same(format!("{n}")),
            same(format!("0x{n:08x}")),
            same(format!("0{n:o}")),
            same(format!("{a}.0x{b:02X}.0{c:o}.{d}")),
            same(format!("{a}.{b}.{}", u32::from(c) * 256 + u32::from(d))),
            same(format!("{a}.{}", n & 0x00ff_ffff)),
            same(format!("{a:03}.{b:03}.{c:03}.{d:03}")),
            same(format!("{a}%2E{b}%2e{c}%2E{d}")),
            same(format!("{a}%252E{b}%252E{c}%252E{d}")),
            same(escaped.clone()),
            same(escaped.replace('%', "%25")),
            same(format!("{a}\u{3002}{b}\u{ff0e}{c}\u{ff61}{d}")),
            same(format!("{a}\\.{b}\\.{c}\\.{d}")),
            same(format!("::ffff:{dotted}")),
            same(format!("::FFFF:{:x}:{:x}", n >> 16, n & 0xffff)),
            same(format!("0:0:0:0:0:ffff:{:04x}:{:04x}", n >> 16, n & 0xffff)),
            same(format!("64:ff9b::{:x}:{:x}", n >> 16, n & 0xffff)),
            same(format!("2002:{:x}:{:x}::1", n >> 16, n & 0xffff)),
            in_a(format!("http%3A%2F%2F{dotted}%2Fx"), &dotted),
            in_a(format!("tcp:{dotted}"), &dotted),
        ];
        out.push(same(format!(
            "http%253A%252F%252F{a}%255B%252E%255D{b}.{c}.{d}"
        )));
        out
    }

    /// The same for an IPv6 address.
    fn v6_spellings(address: Ipv6Addr) -> Vec<(String, String)> {
        let groups = address.segments();
        let n = u128::from(address);
        let short = address.to_string();
        let full = groups.map(|g| format!("{g:04x}")).join(":");
        let nibbles: Vec<String> = (0..32)
            .map(|i| format!("{:x}", (n >> (4 * i)) & 0xf))
            .collect();
        let same = |s: String| (s.clone(), s);
        let in_a = |whole: String, part: &str| (whole, part.to_owned());
        let zone = |from: usize| format!("{}.ip6.arpa", nibbles.get(from..).unwrap().join("."));
        vec![
            same(short.clone()),
            same(short.to_uppercase()),
            same(full.clone()),
            same(full.to_uppercase()),
            same(groups.map(|g| format!("{g:x}")).join(":")),
            same(short.replace(':', "[:]")),
            same(short.replace(':', "\\u003a")),
            same(short.replace(':', "&#58;")),
            in_a(format!("{full}.443"), &full),
            in_a(format!("{full}:443"), &full),
            same(short.replace(':', "%3A")),
            same(short.replace(':', "%253a")),
            same(format!("[{short}]")),
            same(format!("{}.ipv6-literal.net", short.replace(':', "-"))),
            same(zone(0)),
            same(zone(0).to_uppercase()),
            same(zone(16)),
            same(format!("0x{n:032x}")),
            same(format!("{n:032X}")),
            same(n.to_string()),
        ]
    }

    const BEFORE: &[&str] = &[
        "", "seen ", "u=", "(", "\"", "GET /?h=", "addr:", "x\n", "é ",
    ];
    const AFTER: &[&str] = &["", " ok", ")", "/path", "\"", "\n", ",", "."];

    /// A filter protecting exactly `address` (and, through it, nothing else).
    fn protecting(address: IpAddr) -> OpsecFilter {
        OpsecFilter::new(&OpsecSnapshot {
            networks: vec![Cidr::host(address)],
            strings: Vec::new(),
            internal_suffixes: Vec::new(),
        })
    }

    fn gone(
        filter: &OpsecFilter,
        (whole, part): &(String, String),
        before: &str,
        after: &str,
    ) -> Result<(), TestCaseError> {
        let text = format!("{before}{whole}{after}");
        let (out, n) = filter.scrub(&text);
        prop_assert!(n > 0, "nothing found in {text:?}");
        prop_assert!(
            !out.to_lowercase().contains(&part.to_lowercase()),
            "{part:?} left {text:?} as {out:?}"
        );
        // What is left holds nothing a second pass would find.
        prop_assert_eq!(filter.scrub(&out).1, 0, "{:?} -> {:?}", text, out);
        Ok(())
    }

    /// Words that hold nothing protected, however they are put together.
    const HARMLESS: &[&str] = &[
        "GET ",
        "443",
        "v1.2.3",
        "2026-12-22T03:12:44Z",
        "203.0.113.7",
        "203.0.113.7-203.0.113.9",
        "1.0.168.192.in-addr.arpa",
        "%2F",
        "%252E",
        "[.]",
        "[dot]",
        "(.)",
        "hxxp://",
        "0x1f",
        "0755",
        "3325256713",
        "0xc633640b",
        "2a01:4f8::1235",
        "edge-fw-02",
        " ",
        ".",
        ":",
        "-",
        "_",
        "\\.",
        "é",
        "\u{3002}",
        "%",
        "%zz",
        "[",
        "]",
        "()",
        "example.net",
    ];

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn no_spelling_of_a_protected_address_survives(
            octets in (11u8..=223, any::<u8>(), any::<u8>(), any::<u8>()),
            before in proptest::sample::select(BEFORE),
            after in proptest::sample::select(AFTER),
        ) {
            let address = Ipv4Addr::new(octets.0, octets.1, octets.2, octets.3);
            let filter = protecting(IpAddr::V4(address));
            for spelling in v4_spellings(address) {
                gone(&filter, &spelling, before, after)?;
            }
        }

        #[test]
        fn no_spelling_of_a_protected_ipv6_address_survives(
            host in any::<u64>(),
            subnet in any::<u16>(),
            before in proptest::sample::select(BEFORE),
            after in proptest::sample::select(AFTER),
        ) {
            let address =
                Ipv6Addr::from((0x2a01_04f8u128 << 96) | (u128::from(subnet) << 64) | u128::from(host));
            let filter = protecting(IpAddr::V6(address));
            for spelling in v6_spellings(address) {
                gone(&filter, &spelling, before, after)?;
            }
        }

        #[test]
        fn no_spelling_of_a_protected_name_survives(
            name in "[g-z]{3,8}-[g-z]{2,4}-[0-9]{2}(\\.[g-z]{3,6}\\.example)?",
            before in proptest::sample::select(BEFORE),
            after in proptest::sample::select(AFTER),
        ) {
            let filter = OpsecFilter::new(&OpsecSnapshot {
                networks: Vec::new(),
                strings: vec![name.clone()],
                internal_suffixes: Vec::new(),
            });
            let escaped: String = name.bytes().map(|b| format!("%{b:02x}")).collect();
            let spellings = [
                name.clone(),
                name.to_uppercase(),
                name.replace('-', "%2D"),
                name.replace('-', "%252D").replace('.', "%2E"),
                escaped.clone(),
                escaped.replace('%', "%25"),
                name.replace('.', "[.]"),
                name.replace('.', "[dot]"),
                name.replace('.', "(.)"),
                name.replace('.', "\\."),
                name.replace('.', "\u{3002}"),
                name.replace('-', "\\u002d"),
                name.replace('-', "&#45;"),
                name.replace('-', "\u{ad}-"),
                name.chars().map(|c| format!("{c}\\x00")).collect(),
            ];
            for spelling in spellings {
                gone(&filter, &(spelling.clone(), spelling), before, after)?;
            }
        }

        #[test]
        fn text_without_protected_values_is_unchanged(
            words in proptest::collection::vec(proptest::sample::select(HARMLESS), 0..24),
        ) {
            let filter = OpsecFilter::new(&OpsecSnapshot {
                networks: vec![
                    Cidr::host("45.155.205.99".parse().unwrap()),
                    Cidr::host("2a01:4f8::1234".parse().unwrap()),
                ],
                strings: vec!["edge-fw-01".into()],
                internal_suffixes: vec!["corp.example.com".into()],
            });
            let text = words.concat();
            // Glued after a `%`, the range reads as a URL escape and a range from `3.0.113.7`,
            // which covers a protected address: not a harmless text.
            prop_assume!(!text.contains("%203.0.113.7-"));
            prop_assert_eq!(filter.scrub(&text), (text.clone(), 0));
        }

        #[test]
        fn any_text_is_scrubbed_without_panic(text in any::<String>()) {
            let filter = filter();
            let _ = filter.scrub(&text);
        }
    }
}
