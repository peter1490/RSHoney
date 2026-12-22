//! The console's known-scanner and allow lists, as the pipeline matches them.
//!
//! A network or a name is read by the functions the API writes them with
//! ([`rsh_alert::console::values`]). A record that cannot be read does not stop every
//! publication: what it might have covered is held back ([`Holds`]), and only when that
//! cannot be told, everything.

use std::net::IpAddr;

use rsh_alert::console::values::{self, NetworkError};
use rsh_publish::indicator::{HashAlgorithm, IndicatorValue, UrlHost};
use rsh_publish::net::Cidr;
use rsh_publish::{AllowCategory, AllowEntry, AllowMatcher};
use serde::Deserialize;
use serde_json::Value;

/// Longest list value looked at, bytes.
const MAX_VALUE: usize = 2048;

/// Most names named in a reason.
const NAMED: usize = 8;

/// What is not published because a record of the lists cannot be read: what it might allow.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Holds {
    /// Everything: the allow-list is not whole, or one of its records says nothing about
    /// what it covers.
    pub everything: bool,
    /// Every address and network, and URLs on them (an unreadable allow entry of a network).
    pub addresses: bool,
    /// The same, for unreadable known scanners, until the last of them expires
    /// (`i64::MAX`: none of them expires).
    pub scanners_until_ms: Option<i64>,
    /// Every name, and URLs on them.
    pub names: bool,
    /// Names equal to, under or above one of these, which are written like names and are
    /// not.
    pub related_names: Vec<String>,
    /// Every file hash.
    pub file_hashes: bool,
    /// Every client fingerprint.
    pub fingerprints: bool,
}

/// Whether one of the names is the other or a parent of it.
fn related(a: &str, b: &str) -> bool {
    let under = |a: &str, b: &str| {
        a.strip_suffix(b)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    };
    under(a, b) || under(b, a)
}

impl Holds {
    fn addresses_at(&self, now_ms: i64) -> bool {
        self.addresses || self.scanners_until_ms.is_some_and(|until| until > now_ms)
    }

    fn name(&self, name: &str) -> bool {
        self.names || self.related_names.iter().any(|n| related(name, n))
    }

    /// Whether anything is held back at `now_ms`.
    #[must_use]
    pub fn any(&self, now_ms: i64) -> bool {
        self.everything
            || self.addresses_at(now_ms)
            || self.names
            || !self.related_names.is_empty()
            || self.file_hashes
            || self.fingerprints
    }

    /// Whether `value` is held back at `now_ms`.
    #[must_use]
    pub fn covers(&self, value: &IndicatorValue, now_ms: i64) -> bool {
        self.everything
            || match value {
                IndicatorValue::Address { .. } | IndicatorValue::Network { .. } => {
                    self.addresses_at(now_ms)
                }
                IndicatorValue::Domain { value } => self.name(value),
                IndicatorValue::Url { .. } => match value.url_host() {
                    Some(UrlHost::Address(_)) => self.addresses_at(now_ms),
                    Some(UrlHost::Domain(d)) => self.name(&d),
                    None => self.any(now_ms),
                },
                IndicatorValue::FileHash { .. } => self.file_hashes,
                IndicatorValue::ClientFingerprint { .. } => self.fingerprints,
            }
    }

    /// Holds the addresses until `until_ms`, for a known scanner that cannot be read.
    fn scanner(&mut self, until_ms: Option<i64>) {
        let until = until_ms.unwrap_or(i64::MAX);
        self.scanners_until_ms = Some(self.scanners_until_ms.map_or(until, |t| t.max(until)));
    }

    /// Holds every address: too many known scanners to read them all.
    pub(super) fn all_scanners(&mut self) {
        self.scanner(None);
    }

    /// What an operator is told is not published; `None` when nothing is held.
    #[must_use]
    pub fn describe(&self) -> Option<String> {
        if self.everything {
            return Some("nothing is published to feeds".to_owned());
        }
        let mut what = Vec::new();
        if self.addresses || self.scanners_until_ms.is_some() {
            what.push("addresses and networks".to_owned());
        }
        if self.names {
            what.push("domain names".to_owned());
        } else if !self.related_names.is_empty() {
            let names: Vec<&str> = self
                .related_names
                .iter()
                .take(NAMED)
                .map(String::as_str)
                .collect();
            what.push(format!("names related to {}", names.join(", ")));
        }
        if self.file_hashes {
            what.push("file hashes".to_owned());
        }
        if self.fingerprints {
            what.push("client fingerprints".to_owned());
        }
        (!what.is_empty()).then(|| format!("not published to feeds: {}", what.join(", ")))
    }
}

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
    /// What is held back for what could not be read.
    pub holds: Holds,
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

/// Whether `value` names an address or a network, however written.
fn names_an_address(value: &str) -> bool {
    !matches!(values::network(value), Err(NetworkError::NotANetwork))
        || values::labels(value).is_some_and(|l| l.parse::<IpAddr>().is_ok())
}

/// The networks a stored value covers, pushed to `into`; `Err` says what is wrong with it
/// (`into` then holds the readings it may have had, or nothing).
fn networks_of(value: &str, into: &mut Vec<Cidr>) -> Result<(), String> {
    let known = values::covered(value).unwrap_or_default();
    into.extend(
        known
            .iter()
            .filter_map(|n| Cidr::parse(&n.to_string()).ok()),
    );
    match values::network(value) {
        Ok(_) => Ok(()),
        Err(e) if known.is_empty() => Err(format!("{value:.64}: {e}")),
        Err(e) => {
            let both: Vec<String> = known.iter().map(ToString::to_string).collect();
            Err(format!("{value:.64}: {e}; read as {}", both.join(" and ")))
        }
    }
}

impl Lists {
    /// Adds the scanner in `spec` (a stored `KnownScanner`). `Err` says what of it cannot be
    /// read; what that may cover is held back.
    pub fn add_scanner(&mut self, spec: &Value) -> Result<(), String> {
        let s = match StoredScanner::deserialize(spec) {
            Ok(s) => s,
            Err(e) => {
                self.holds.scanner(None);
                return Err(e.to_string());
            }
        };
        let expires_at_ms = s.expires_at.map(|t| t.unix_millis());
        let (mut networks, mut wrong) = (Vec::new(), Vec::new());
        for n in &s.networks {
            let before = networks.len();
            if let Err(e) = networks_of(n, &mut networks) {
                wrong.push(e);
                if networks.len() == before {
                    self.holds.scanner(expires_at_ms);
                }
            }
        }
        if !networks.is_empty() {
            self.scanners.push(Scanner {
                name: s.name.chars().take(128).collect(),
                networks,
                expires_at_ms,
            });
        } else if s.networks.is_empty() {
            // `network` written for `networks`: what it lists is not known.
            self.holds.scanner(expires_at_ms);
            wrong.push("no network".to_owned());
        }
        if wrong.is_empty() {
            Ok(())
        } else {
            Err(wrong.join("; "))
        }
    }

    /// Adds the entry in `spec` (a stored `AllowEntry`). `Err` says why it cannot be read;
    /// what it may cover is then held back.
    pub fn add_allow(&mut self, spec: &Value) -> Result<(), String> {
        let s = match StoredAllow::deserialize(spec) {
            Ok(s) => s,
            Err(e) => {
                self.holds.everything = true;
                return Err(e.to_string());
            }
        };
        if s.value.len() > MAX_VALUE {
            match s.kind.as_str() {
                "network" => self.holds.addresses = true,
                "domain" => self.holds.names = true,
                "hash" => self.holds.file_hashes = true,
                "fingerprint" => self.holds.fingerprints = true,
                _ => self.holds.everything = true,
            }
            return Err("value too long".into());
        }
        let mut wrong = Ok(());
        let matchers = match s.kind.as_str() {
            "network" => {
                let mut networks = Vec::new();
                wrong = networks_of(&s.value, &mut networks);
                self.holds.addresses |= networks.is_empty();
                networks
                    .into_iter()
                    .map(|value| AllowMatcher::Network { value })
                    .collect()
            }
            "domain" => match values::name(&s.value) {
                Some(value) => vec![AllowMatcher::Domain { value }],
                None => {
                    // An address in a name's place: it is what the entry's author meant.
                    self.holds.addresses |= names_an_address(&s.value);
                    match values::labels(&s.value).filter(|l| l.parse::<IpAddr>().is_err()) {
                        Some(written) => self.holds.related_names.push(written),
                        None => self.holds.names = true,
                    }
                    return Err(format!("not a domain name: {:.64}", s.value));
                }
            },
            "hash" => {
                let Some(algorithm) = s
                    .algorithm
                    .and_then(|a| serde_json::from_value::<HashAlgorithm>(a).ok())
                else {
                    self.holds.file_hashes = true;
                    return Err("no digest algorithm".into());
                };
                let Some(value) = values::digest(&s.value, algorithm.hex_len()) else {
                    self.holds.file_hashes = true;
                    return Err(format!("not a digest: {:.64}", s.value));
                };
                vec![AllowMatcher::Hash { algorithm, value }]
            }
            "fingerprint" => {
                let Some(method) = s.method else {
                    self.holds.fingerprints = true;
                    return Err("no fingerprint method".into());
                };
                vec![AllowMatcher::Fingerprint {
                    method,
                    value: values::fingerprint(&s.value),
                }]
            }
            other => {
                self.holds.everything = true;
                return Err(format!("unknown kind {other:.32}"));
            }
        };
        for matcher in matchers {
            self.allow.push(Allowed {
                category: s.category.chars().take(32).collect(),
                entry: AllowEntry {
                    category: category_of(&s.category),
                    matcher,
                    note: String::new(),
                },
            });
        }
        wrong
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

    /// The next time at which a scanner entry, or what is held back for one, ends after
    /// `now_ms`.
    pub fn next_expiry(&self, now_ms: i64) -> Option<i64> {
        self.scanners
            .iter()
            .filter_map(|s| s.expires_at_ms)
            .chain(self.holds.scanners_until_ms.filter(|t| *t < i64::MAX))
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

    fn domain(v: &str) -> IndicatorValue {
        IndicatorValue::Domain { value: v.into() }
    }

    fn url(v: &str) -> IndicatorValue {
        IndicatorValue::Url { value: v.into() }
    }

    fn address(v: &str) -> IndicatorValue {
        IndicatorValue::Address { value: ip(v) }
    }

    fn fingerprint() -> IndicatorValue {
        IndicatorValue::ClientFingerprint {
            method: "ja3".into(),
            value: "ab".into(),
        }
    }

    #[test]
    fn a_name_that_cannot_be_read_holds_its_relatives_only() {
        let mut l = Lists::default();
        l.add_allow(&json!({"category": "partner", "kind": "domain",
                            "value": "xn--a.partner-site.com"}))
            .expect_err("not a name");
        let holds = &l.holds;
        // The name, what is under it and what it is under; nothing else.
        for held in [
            domain("xn--a.partner-site.com"),
            domain("www.xn--a.partner-site.com"),
            domain("partner-site.com"),
            url("http://partner-site.com/x"),
        ] {
            assert!(holds.covers(&held, 0), "{held:?}");
        }
        for free in [
            domain("other-site.com"),
            domain("site.com.example"),
            domain("notpartner-site.com"),
            url("http://other-site.com/x"),
            url("http://192.0.2.1/x"),
            address("192.0.2.1"),
            fingerprint(),
        ] {
            assert!(!holds.covers(&free, 0), "{free:?}");
        }
        // What is not even written like a name could be any name.
        l.add_allow(&json!({"category": "partner", "kind": "domain", "value": "a b"}))
            .expect_err("not a name");
        assert!(l.holds.covers(&domain("other-site.com"), 0));
        assert!(!l.holds.covers(&address("192.0.2.1"), 0));
    }

    #[test]
    fn a_scanner_that_cannot_be_read_holds_addresses_until_it_expires() {
        let mut l = Lists::default();
        l.add_scanner(&json!({"name": "a", "networks": ["nope"],
                              "expires_at": "2026-01-02T00:00:00Z"}))
            .expect_err("unreadable");
        let before = 1_767_225_600_000; // 2026-01-01
        let after = before + 2 * 86_400_000;
        assert!(l.holds.covers(&address("192.0.2.1"), before));
        assert!(l.holds.covers(&url("http://192.0.2.1/x"), before));
        assert!(!l.holds.covers(&domain("example.com"), before));
        assert_eq!(l.next_expiry(before), Some(before + 86_400_000));
        assert!(!l.holds.any(after));
    }

    #[test]
    fn a_network_that_reads_two_ways_is_listed_both_ways_and_reported() {
        let mut l = Lists::default();
        let why = l
            .add_allow(&json!({"category": "partner", "kind": "network",
                               "value": "::ffff:192.0.2.0/24"}))
            .expect_err("two readings");
        assert!(why.contains("read as 192.0.2.0/24 and ::/24"), "{why}");
        assert_eq!(l.allow_of(ip("192.0.2.7")), Some("partner"));
        assert_eq!(l.allow_of(ip("::1")), Some("partner"));
        // Both readings are listed, so nothing else has to wait.
        assert_eq!(l.holds, Holds::default());
    }

    #[test]
    fn a_scanner_without_a_network_holds_addresses() {
        for spec in [
            json!({"name": "partner", "network": ["192.0.2.0/24"]}),
            json!({"name": "partner"}),
            json!({"name": "partner", "networks": []}),
        ] {
            let mut l = Lists::default();
            l.add_scanner(&spec).expect_err("no network");
            assert!(l.holds.covers(&address("192.0.2.1"), 0), "{spec}");
            assert!(!l.holds.covers(&domain("example.com"), 0), "{spec}");
        }
    }

    #[test]
    fn a_name_entry_that_holds_an_address_holds_addresses_too() {
        for value in [
            "192.0.2.7",
            "192.0.2.7.",
            "192.0.2.0/24",
            "2001:db8::/32",
            "::ffff:192.0.2.0/24",
            "::/24",
        ] {
            let mut l = Lists::default();
            l.add_allow(&json!({"category": "partner", "kind": "domain", "value": value}))
                .expect_err("not a name");
            assert!(l.holds.covers(&address("192.0.2.7"), 0), "{value}");
            assert!(l.holds.covers(&domain("other-site.com"), 0), "{value}");
        }
    }

    #[test]
    fn a_network_at_zero_holds_every_address() {
        let mut l = Lists::default();
        let why = l
            .add_allow(&json!({"category": "partner", "kind": "network", "value": "::/24"}))
            .expect_err("unknown");
        assert!(why.contains("may be an IPv4 network"), "{why}");
        assert!(l.holds.covers(&address("192.0.2.7"), 0));
        let mut l = Lists::default();
        l.add_scanner(&json!({"name": "a", "networks": ["::/24"]}))
            .expect_err("unknown");
        assert!(l.holds.covers(&address("192.0.2.7"), 0));
    }

    #[test]
    fn a_digest_that_is_not_one_is_said_and_holds_the_hashes() {
        for value in [
            "a".repeat(63),
            format!("{}g", "a".repeat(63)),
            "sha256".into(),
        ] {
            let mut l = Lists::default();
            l.add_allow(
                &json!({"category": "operator", "kind": "hash", "algorithm": "sha256",
                                "value": value}),
            )
            .expect_err("not a digest");
            assert!(l.holds.file_hashes, "{value}");
        }
        let mut l = Lists::default();
        l.add_allow(
            &json!({"category": "operator", "kind": "hash", "algorithm": "sha256",
                            "value": format!(" {} ", "AB".repeat(32))}),
        )
        .expect("read");
        l.add_allow(
            &json!({"category": "operator", "kind": "fingerprint", "method": "ja3",
                            "value": "E7D705A3286E19EA42F587B344EE6865"}),
        )
        .expect("read");
        let values: Vec<&str> = l
            .allow
            .iter()
            .map(|a| match &a.entry.matcher {
                AllowMatcher::Hash { value, .. } | AllowMatcher::Fingerprint { value, .. } => {
                    value.as_str()
                }
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            values,
            ["ab".repeat(32).as_str(), "e7d705a3286e19ea42f587b344ee6865"]
        );
    }

    #[test]
    fn what_is_said_of_holds() {
        assert_eq!(Holds::default().describe(), None);
        let everything = Holds {
            everything: true,
            ..Holds::default()
        };
        assert_eq!(
            everything.describe().as_deref(),
            Some("nothing is published to feeds")
        );
        let some = Holds {
            addresses: true,
            related_names: vec!["example.com".into()],
            fingerprints: true,
            ..Holds::default()
        };
        assert_eq!(
            some.describe().as_deref(),
            Some(
                "not published to feeds: addresses and networks, \
                 names related to example.com, client fingerprints"
            )
        );
    }
}
