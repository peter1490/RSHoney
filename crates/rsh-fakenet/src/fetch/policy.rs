//! Fetch-proxy policy (serde). The default denies everything.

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
        }
    }
}

impl FetchPolicy {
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
