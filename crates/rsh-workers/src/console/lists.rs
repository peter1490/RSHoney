//! The console's known-scanner and allow lists, as the pipeline matches them.

use std::net::IpAddr;

use rsh_publish::net::Cidr;
use rsh_publish::{AllowCategory, AllowEntry, AllowMatcher};
use serde::Deserialize;
use serde_json::Value;

/// Longest list value looked at, bytes.
const MAX_VALUE: usize = 2048;

/// A scanner the console lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scanner {
    /// Its name.
    pub name: String,
    /// Its networks.
    pub networks: Vec<Cidr>,
    /// The entry stops applying at this time, Unix milliseconds.
    pub expires_at_ms: Option<i64>,
}

/// An allow-list entry.
#[derive(Clone, Debug, PartialEq)]
pub struct Allowed {
    /// The console's category (`research_scanner`, `partner`…).
    pub category: String,
    /// What it matches, in rsh-publish's form.
    pub entry: AllowEntry,
}

/// The lists in force.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Lists {
    /// Known scanners.
    pub scanners: Vec<Scanner>,
    /// Allow-list entries.
    pub allow: Vec<Allowed>,
}

#[derive(Deserialize)]
struct StoredScanner {
    name: String,
    #[serde(default)]
    networks: Vec<String>,
    #[serde(default)]
    expires_at: Option<rsh_core::Timestamp>,
}

#[derive(Deserialize)]
struct StoredAllow {
    category: String,
    kind: String,
    value: String,
    #[serde(default)]
    algorithm: Option<Value>,
    #[serde(default)]
    method: Option<String>,
}

fn category_of(name: &str) -> AllowCategory {
    match name {
        "research_scanner" => AllowCategory::ResearchScanner,
        "content_delivery" => AllowCategory::ContentDelivery,
        "shared_egress" => AllowCategory::SharedEgress,
        _ => AllowCategory::Operator,
    }
}

impl Lists {
    /// Adds the scanner in `spec` (a stored `KnownScanner`); `Err` says why it cannot be read.
    pub fn add_scanner(&mut self, spec: &Value) -> Result<(), String> {
        let s = StoredScanner::deserialize(spec).map_err(|e| e.to_string())?;
        let mut networks = Vec::new();
        for n in &s.networks {
            networks.push(Cidr::parse(n).map_err(|e| format!("{e}: {:.64}", n))?);
        }
        if networks.is_empty() {
            return Err("no network".into());
        }
        self.scanners.push(Scanner {
            name: s.name.chars().take(128).collect(),
            networks,
            expires_at_ms: s.expires_at.map(|t| t.unix_millis()),
        });
        Ok(())
    }

    /// Adds the entry in `spec` (a stored `AllowEntry`); `Err` says why it cannot be read.
    pub fn add_allow(&mut self, spec: &Value) -> Result<(), String> {
        let s = StoredAllow::deserialize(spec).map_err(|e| e.to_string())?;
        if s.value.len() > MAX_VALUE {
            return Err("value too long".into());
        }
        let matcher = match s.kind.as_str() {
            "network" => AllowMatcher::Network {
                value: Cidr::parse(&s.value).map_err(|e| e.to_string())?,
            },
            "domain" => {
                rsh_publish::indicator::canonical_domain(&s.value, 1)
                    .map_err(|_| "not a domain name".to_owned())?;
                AllowMatcher::Domain { value: s.value }
            }
            "hash" => AllowMatcher::Hash {
                algorithm: s
                    .algorithm
                    .and_then(|a| serde_json::from_value(a).ok())
                    .ok_or_else(|| "no digest algorithm".to_owned())?,
                value: s.value,
            },
            "fingerprint" => AllowMatcher::Fingerprint {
                method: s.method.ok_or_else(|| "no fingerprint method".to_owned())?,
                value: s.value,
            },
            other => return Err(format!("unknown kind {other:.32}")),
        };
        self.allow.push(Allowed {
            category: s.category.chars().take(32).collect(),
            entry: AllowEntry {
                category: category_of(&s.category),
                matcher,
                note: String::new(),
            },
        });
        Ok(())
    }

    /// The scanner listing `ip` at `now_ms`.
    pub fn scanner_of(&self, ip: IpAddr, now_ms: i64) -> Option<&Scanner> {
        self.scanners.iter().find(|s| {
            s.expires_at_ms.is_none_or(|e| e > now_ms) && s.networks.iter().any(|n| n.contains(ip))
        })
    }

    /// The category of the first allow-list entry holding the address `ip`.
    pub fn allow_of(&self, ip: IpAddr) -> Option<&str> {
        let host = Cidr::host(ip);
        self.allow.iter().find_map(|a| match &a.entry.matcher {
            AllowMatcher::Network { value } if value.overlaps(&host) => Some(a.category.as_str()),
            _ => None,
        })
    }

    /// What a blocking feed must never carry: the allow-list, and the known scanners in force
    /// at `now_ms` (they are not attackers).
    pub fn never_blocked(&self, now_ms: i64) -> Vec<AllowEntry> {
        let scanners = self
            .scanners
            .iter()
            .filter(|s| s.expires_at_ms.is_none_or(|e| e > now_ms))
            .flat_map(|s| s.networks.iter())
            .map(|n| AllowEntry {
                category: AllowCategory::ResearchScanner,
                matcher: AllowMatcher::Network { value: *n },
                note: String::new(),
            });
        self.allow
            .iter()
            .map(|a| a.entry.clone())
            .chain(scanners)
            .collect()
    }

    /// The next time at which a scanner entry ends after `now_ms`.
    pub fn next_expiry(&self, now_ms: i64) -> Option<i64> {
        self.scanners
            .iter()
            .filter_map(|s| s.expires_at_ms)
            .filter(|e| *e > now_ms)
            .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("address")
    }

    #[test]
    fn scanners_match_until_they_expire() {
        let mut l = Lists::default();
        l.add_scanner(
            &json!({"name": "acme", "networks": ["192.0.2.0/24", "2001:db8::1"],
                              "expires_at": "2026-01-02T00:00:00Z"}),
        )
        .expect("read");
        let before = 1_767_225_600_000; // 2026-01-01
        assert_eq!(
            l.scanner_of(ip("192.0.2.9"), before)
                .map(|s| s.name.as_str()),
            Some("acme")
        );
        assert!(l.scanner_of(ip("2001:db8::1"), before).is_some());
        assert!(l.scanner_of(ip("198.51.100.1"), before).is_none());
        let after = before + 2 * 86_400_000;
        assert!(l.scanner_of(ip("192.0.2.9"), after).is_none());
        assert_eq!(l.never_blocked(before).len(), 2);
        assert!(l.never_blocked(after).is_empty());
    }

    #[test]
    fn allow_entries_are_read_by_kind() {
        let mut l = Lists::default();
        for spec in [
            json!({"category": "partner", "kind": "network", "value": "198.51.100.0/24"}),
            json!({"category": "own_organisation", "kind": "domain", "value": "example.com"}),
            json!({"category": "operator", "kind": "hash", "algorithm": "sha256",
                   "value": "a".repeat(64)}),
            json!({"category": "operator", "kind": "fingerprint", "method": "ja4", "value": "t13"}),
        ] {
            l.add_allow(&spec).expect("read");
        }
        assert_eq!(l.allow_of(ip("198.51.100.7")), Some("partner"));
        assert!(l.allow_of(ip("192.0.2.1")).is_none());
        for bad in [
            json!({"category": "partner", "kind": "network", "value": "nope"}),
            json!({"category": "partner", "kind": "hash", "value": "ab"}),
            json!({"category": "partner", "kind": "planet", "value": "x"}),
            json!({}),
        ] {
            assert!(l.add_allow(&bad).is_err(), "{bad}");
        }
    }
}
