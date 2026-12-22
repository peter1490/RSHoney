//! Fetch-proxy policy (serde). The default denies everything.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::config::{Cidr, ConfigError, NamePattern, PortRange};

/// Which decoys or sessions a rule applies to.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Selector {
    /// Nobody.
    #[default]
    None,
    /// Everybody.
    All,
    /// Only these identifiers.
    Only(Vec<String>),
}

impl Selector {
    /// Whether `id` is selected.
    pub fn allows(&self, id: &str) -> bool {
        match self {
            Self::None => false,
            Self::All => true,
            Self::Only(ids) => ids.iter().any(|i| i == id),
        }
    }

    /// The identifiers both selectors select.
    pub fn intersect(&self, other: &Selector) -> Selector {
        match (self, other) {
            (Self::None, _) | (_, Self::None) => Self::None,
            (Self::All, x) | (x, Self::All) => x.clone(),
            (Self::Only(a), Self::Only(b)) => {
                let b: HashSet<&String> = b.iter().collect();
                Self::Only(a.iter().filter(|i| b.contains(i)).cloned().collect())
            }
        }
    }
}

/// Most port ranges the narrowest of two policies keeps (dropping ranges only narrows).
const MAX_MEET_PORT_RANGES: usize = 1024;

/// Ports allowed by both lists (an empty list allows any port). When no port is common the
/// result is `[0]`: port 0 is never fetched from, so nothing is allowed.
fn ports_meet(a: &[PortRange], b: &[PortRange]) -> Vec<PortRange> {
    if a.is_empty() {
        return b.iter().take(MAX_MEET_PORT_RANGES).copied().collect();
    }
    if b.is_empty() {
        return a.iter().take(MAX_MEET_PORT_RANGES).copied().collect();
    }
    let mut out: Vec<PortRange> = Vec::new();
    'outer: for x in a {
        for y in b {
            let first = x.first.max(y.first);
            let last = x.last.min(y.last);
            if first <= last {
                let r = PortRange { first, last };
                if !out.contains(&r) {
                    if out.len() >= MAX_MEET_PORT_RANGES {
                        break 'outer;
                    }
                    out.push(r);
                }
            }
        }
    }
    if out.is_empty() {
        out.push(PortRange::single(0));
    }
    out
}

/// The identity used for real-internet fetches. It must be unrelated to any decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EgressIdentity {
    /// Local IPv4 address to bind before connecting (the egress address).
    pub bind_v4: Option<Ipv4Addr>,
    /// Local IPv6 address to bind before connecting.
    pub bind_v6: Option<Ipv6Addr>,
    /// `User-Agent` sent with every fetch (the twin's own headers are never forwarded).
    pub user_agent: String,
    /// `Accept` header.
    pub accept: String,
    /// `Accept-Language` header (omitted when `None`).
    pub accept_language: Option<String>,
}

impl Default for EgressIdentity {
    fn default() -> Self {
        Self {
            bind_v4: None,
            bind_v6: None,
            user_agent: "Mozilla/5.0".into(),
            accept: "*/*".into(),
            accept_language: None,
        }
    }
}

/// Fetch-proxy policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FetchPolicy {
    /// Master switch.
    pub enabled: bool,
    /// Decoys whose twins may fetch.
    pub decoys: Selector,
    /// Sessions that may fetch (in addition to the decoy check).
    pub sessions: Selector,
    /// URL schemes allowed; only `http` and `https` are ever honoured.
    pub schemes: Vec<String>,
    /// Destination ports allowed (empty: any).
    pub ports: Vec<PortRange>,
    /// Hosts never fetched from (in addition to the built-in list).
    pub deny_hosts: Vec<NamePattern>,
    /// Networks never connected to (in addition to the built-in forbidden ranges).
    pub deny_cidrs: Vec<Cidr>,
    /// Allow URLs with a query string (it may carry data identifying the decoy).
    pub allow_query: bool,
    /// Verify the origin's certificate for `https`.
    pub verify_tls: bool,
    /// Largest body retrieved, in bytes.
    pub max_bytes: u64,
    /// Largest response head, in bytes.
    pub max_header_bytes: usize,
    /// Redirects followed.
    pub max_redirects: u8,
    /// Deadline for the whole fetch, redirects included.
    pub timeout_ms: u64,
    /// Deadline for each TCP connection attempt.
    pub connect_timeout_ms: u64,
    /// Fetches per minute across all sessions.
    pub rate_per_minute: u32,
    /// Fetches allowed in a burst.
    pub burst: u32,
    /// Fetches per session.
    pub max_fetches_per_session: u32,
    /// Bytes per session.
    pub max_bytes_per_session: u64,
    /// Sessions tracked for quotas; new sessions are refused beyond this.
    pub max_tracked_sessions: usize,
    /// Egress identity.
    pub egress: EgressIdentity,
    /// Response cache.
    pub cache: super::cache::FetchCacheConfig,
}

impl Default for FetchPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            decoys: Selector::None,
            sessions: Selector::None,
            schemes: vec!["http".into(), "https".into()],
            ports: vec![PortRange::single(80), PortRange::single(443)],
            deny_hosts: Vec::new(),
            deny_cidrs: Vec::new(),
            allow_query: false,
            verify_tls: true,
            max_bytes: 16 << 20,
            max_header_bytes: 64 * 1024,
            max_redirects: 5,
            timeout_ms: 30_000,
            connect_timeout_ms: 10_000,
            rate_per_minute: 10,
            burst: 5,
            max_fetches_per_session: 10,
            max_bytes_per_session: 64 << 20,
            max_tracked_sessions: 10_000,
            egress: EgressIdentity::default(),
            cache: super::cache::FetchCacheConfig::default(),
        }
    }
}

impl FetchPolicy {
    /// The narrowest policy both `self` and `other` allow: master switch, selectors, schemes,
    /// ports and query permission are intersected; deny lists are joined; certificate
    /// verification is on if either verifies; every size, count, rate and time limit is the
    /// smaller one. The egress identity is `self`'s. A fetch this policy allows is allowed by
    /// both. The result is valid when both are.
    pub fn strictest(&self, other: &FetchPolicy) -> FetchPolicy {
        let mut deny_hosts = self.deny_hosts.clone();
        for h in &other.deny_hosts {
            if !deny_hosts.contains(h) {
                deny_hosts.push(h.clone());
            }
        }
        let mut deny_cidrs = self.deny_cidrs.clone();
        for c in &other.deny_cidrs {
            if !deny_cidrs.contains(c) {
                deny_cidrs.push(*c);
            }
        }
        FetchPolicy {
            enabled: self.enabled && other.enabled,
            decoys: self.decoys.intersect(&other.decoys),
            sessions: self.sessions.intersect(&other.sessions),
            schemes: self
                .schemes
                .iter()
                .filter(|s| other.schemes.contains(s))
                .cloned()
                .collect(),
            ports: ports_meet(&self.ports, &other.ports),
            deny_hosts,
            deny_cidrs,
            allow_query: self.allow_query && other.allow_query,
            verify_tls: self.verify_tls || other.verify_tls,
            max_bytes: self.max_bytes.min(other.max_bytes),
            max_header_bytes: self.max_header_bytes.min(other.max_header_bytes),
            max_redirects: self.max_redirects.min(other.max_redirects),
            timeout_ms: self.timeout_ms.min(other.timeout_ms),
            connect_timeout_ms: self.connect_timeout_ms.min(other.connect_timeout_ms),
            rate_per_minute: self.rate_per_minute.min(other.rate_per_minute),
            burst: self.burst.min(other.burst),
            max_fetches_per_session: self
                .max_fetches_per_session
                .min(other.max_fetches_per_session),
            max_bytes_per_session: self.max_bytes_per_session.min(other.max_bytes_per_session),
            max_tracked_sessions: self.max_tracked_sessions.min(other.max_tracked_sessions),
            egress: self.egress.clone(),
            cache: self.cache.strictest(&other.cache),
        }
    }

    /// This policy held inside the node policy `ceiling`: everything [`strictest`] narrows
    /// (switch, selectors, schemes, ports, deny lists, query and certificate rules, sizes,
    /// redirects, timeouts, rates, quotas and the cache), so that it can never exceed the
    /// node's. The egress identity is this policy's, with the node's addresses where it has
    /// none.
    ///
    /// [`strictest`]: Self::strictest
    pub fn bounded_by(&self, ceiling: &FetchPolicy) -> FetchPolicy {
        let mut held = self.strictest(ceiling);
        held.egress.bind_v4 = held.egress.bind_v4.or(ceiling.egress.bind_v4);
        held.egress.bind_v6 = held.egress.bind_v6.or(ceiling.egress.bind_v6);
        held
    }

    /// Checks the policy. A policy that fails validation is never installed.
    pub fn validate(&self) -> Result<(), ConfigError> {
        for s in &self.schemes {
            if s != "http" && s != "https" {
                return Err(ConfigError::new(format!(
                    "fetch.schemes: {s:?} is not allowed (http and https only)"
                )));
            }
        }
        if self.timeout_ms == 0 || self.connect_timeout_ms == 0 {
            return Err(ConfigError::new("fetch: timeouts must be > 0"));
        }
        if self.max_header_bytes < 1024 {
            return Err(ConfigError::new("fetch.max_header_bytes must be >= 1024"));
        }
        self.cache.validate()?;
        let ua = &self.egress.user_agent;
        let headers = [
            Some(ua.as_str()),
            Some(self.egress.accept.as_str()),
            self.egress.accept_language.as_deref(),
        ];
        if headers
            .iter()
            .flatten()
            .any(|h| h.bytes().any(|b| b.is_ascii_control()))
        {
            return Err(ConfigError::new(
                "fetch.egress: header values must be printable",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_denies() {
        let p = FetchPolicy::default();
        assert!(!p.enabled);
        assert!(!p.decoys.allows("any"));
        assert!(!p.sessions.allows("any"));
        p.validate().unwrap();
    }

    #[test]
    fn rejects_other_schemes() {
        let p = FetchPolicy {
            schemes: vec!["ftp".into()],
            ..FetchPolicy::default()
        };
        assert!(p.validate().is_err());
    }

    #[test]
    fn selector_serde() {
        let s: Selector = serde_json::from_str("\"all\"").unwrap();
        assert_eq!(s, Selector::All);
        let s: Selector = serde_json::from_str("{\"only\":[\"a\"]}").unwrap();
        assert!(s.allows("a") && !s.allows("b"));
    }
}
