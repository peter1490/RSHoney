//! Reverse DNS with forward confirmation, and pattern rules over host names.
//!
//! A reverse (PTR) name is controlled by whoever controls the address's reverse zone, so an
//! attacker can name their address `scanner.example-research.net`. A name only counts as
//! the address's own when it resolves back to the address (forward confirmation); name rules
//! require that by default.
//!
//! Operational security: a PTR query for an attacker's address reaches the attacker's DNS
//! server through the configured resolver. Use a resolver that cannot be traced to the
//! organisation (see plan 07 §5.1), or leave reverse DNS off.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use regex::{RegexSet, RegexSetBuilder};
use rsh_base::{BoxFuture, Env};
use serde::{Deserialize, Serialize};

use crate::context::{RdnsStatus, ReverseDns};
use crate::lists::ListClass;

/// Errors from a [`Resolver`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum ResolveError {
    /// The name or address has no record of the requested type (NXDOMAIN or empty answer).
    #[error("no record")]
    NotFound,
    /// The query did not complete in time.
    #[error("timed out")]
    Timeout,
    /// Any other failure.
    #[error("resolver failure: {0}")]
    Failed(String),
}

/// DNS lookups needed for reverse DNS with forward confirmation.
pub trait Resolver: Send + Sync + 'static {
    /// PTR names of `ip`, as returned (possibly with a trailing dot).
    fn reverse(&self, ip: IpAddr) -> BoxFuture<'_, Result<Vec<String>, ResolveError>>;
    /// A and AAAA addresses of `name`.
    fn forward<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, ResolveError>>;
}

/// Reverse-DNS settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RdnsConfig {
    /// Master switch. Reverse DNS also needs a resolver to be supplied.
    pub enabled: bool,
    /// Timeout of each DNS query.
    pub query_timeout_ms: u64,
    /// Lookups in flight at once; further lookups wait.
    pub max_concurrent: usize,
    /// How long a resolved name is cached.
    pub positive_ttl_secs: u64,
    /// How long "no name" is cached.
    pub negative_ttl_secs: u64,
    /// How long a failure or timeout is cached, to avoid hammering a broken server.
    pub error_ttl_secs: u64,
    /// At most this many PTR names are kept and forward-checked.
    pub max_names: usize,
}

impl Default for RdnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            query_timeout_ms: 2_000,
            max_concurrent: 64,
            positive_ttl_secs: 6 * 3600,
            negative_ttl_secs: 3600,
            error_ttl_secs: 300,
            max_names: 4,
        }
    }
}

impl RdnsConfig {
    /// Cache lifetime for a record with this status.
    pub fn ttl_for(&self, status: RdnsStatus) -> Duration {
        Duration::from_secs(match status {
            RdnsStatus::Resolved => self.positive_ttl_secs,
            RdnsStatus::NoName => self.negative_ttl_secs,
            RdnsStatus::Failed | RdnsStatus::TimedOut | RdnsStatus::NotLookedUp => {
                self.error_ttl_secs
            }
        })
    }
}

/// Normalises a DNS name: lower case, no trailing dot, letters, digits, `-` and `_` only,
/// labels of 1–63 bytes, at most 253 bytes. Returns `None` for anything else.
pub fn sanitize_dns_name(raw: &str) -> Option<String> {
    let s = raw.trim();
    let s = s.strip_suffix('.').unwrap_or(s);
    if s.is_empty() || s.len() > 253 {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    for label in lower.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
    }
    Some(lower)
}

async fn with_timeout<T>(
    d: Duration,
    f: impl Future<Output = Result<T, ResolveError>>,
) -> Result<T, ResolveError> {
    match tokio::time::timeout(d, f).await {
        Ok(r) => r,
        Err(_) => Err(ResolveError::Timeout),
    }
}

/// Performs one reverse lookup with forward confirmation (no caching, no concurrency limit;
/// [`crate::Enricher`] adds both). With `hint`, the PTR query is skipped and the hint is
/// forward-checked instead.
pub async fn resolve(
    resolver: &dyn Resolver,
    config: &RdnsConfig,
    env: &dyn Env,
    ip: IpAddr,
    hint: Option<&str>,
) -> ReverseDns {
    let ip = ip.to_canonical();
    let timeout = Duration::from_millis(config.query_timeout_ms.max(1));
    let mut rejected = Vec::new();
    let (raw_names, from_hint) = match hint {
        Some(h) => (Ok(vec![h.to_owned()]), true),
        None => (with_timeout(timeout, resolver.reverse(ip)).await, false),
    };
    let raw_names = match raw_names {
        Ok(n) => n,
        Err(e) => {
            let status = match e {
                ResolveError::NotFound => RdnsStatus::NoName,
                ResolveError::Timeout => RdnsStatus::TimedOut,
                ResolveError::Failed(_) => RdnsStatus::Failed,
            };
            return ReverseDns {
                name: None,
                forward_confirmed: false,
                other_names: Vec::new(),
                rejected_names: Vec::new(),
                status,
                from_hint,
                resolved_at: Some(crate::timeutil::now(env)),
            };
        }
    };
    let mut names: Vec<String> = Vec::new();
    for raw in raw_names
        .iter()
        .take(config.max_names.saturating_mul(4).max(1))
    {
        match sanitize_dns_name(raw) {
            Some(n) if !names.contains(&n) => {
                if names.len() < config.max_names {
                    names.push(n);
                }
            }
            Some(_) => {}
            None => {
                if rejected.len() < config.max_names {
                    rejected.push(crate::listfmt::shorten(raw, 255));
                }
            }
        }
    }
    let mut confirmed: Option<usize> = None;
    for (i, name) in names.iter().enumerate() {
        if let Ok(addrs) = with_timeout(timeout, resolver.forward(name)).await
            && addrs.iter().take(64).any(|a| a.to_canonical() == ip)
        {
            confirmed = Some(i);
            break;
        }
    }
    let status = if names.is_empty() {
        RdnsStatus::NoName
    } else {
        RdnsStatus::Resolved
    };
    let chosen = confirmed.unwrap_or(0);
    let name = names.get(chosen).cloned();
    let other_names = names
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != chosen)
        .map(|(_, n)| n.clone())
        .collect();
    ReverseDns {
        name,
        forward_confirmed: confirmed.is_some(),
        other_names,
        rejected_names: rejected,
        status,
        from_hint,
        resolved_at: Some(crate::timeutil::now(env)),
    }
}

fn default_true() -> bool {
    true
}

/// A pattern over host names that identifies a class of source, for example a research
/// scanner's naming scheme or a cloud provider's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameRule {
    /// Rule name, used in provenance.
    pub name: String,
    /// Regular expression (Rust `regex` syntax, linear time) matched against the lower-case
    /// name without trailing dot. Anchor it (`^…$`) to avoid partial matches.
    pub pattern: String,
    pub class: ListClass,
    /// Operator the rule identifies.
    #[serde(default)]
    pub label: Option<String>,
    /// Only apply to forward-confirmed names (default). Unconfirmed names are chosen by the
    /// address owner, so an attacker could claim to be a research scanner.
    #[serde(default = "default_true")]
    pub require_forward_confirmed: bool,
}

/// A rule that matched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameRuleHit {
    pub rule: String,
    pub class: ListClass,
    pub label: Option<String>,
    pub name: String,
}

/// Compiled [`NameRule`]s.
#[derive(Clone, Debug)]
pub struct NameRuleSet {
    rules: Vec<NameRule>,
    set: RegexSet,
}

impl Default for NameRuleSet {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            set: RegexSet::empty(),
        }
    }
}

impl NameRuleSet {
    /// Compiles rules. Fails on an invalid or oversized pattern.
    pub fn new(rules: Vec<NameRule>) -> Result<Self, regex::Error> {
        let set = RegexSetBuilder::new(rules.iter().map(|r| r.pattern.as_str()))
            .size_limit(8 * 1024 * 1024)
            .dfa_size_limit(8 * 1024 * 1024)
            .build()?;
        Ok(Self { rules, set })
    }

    /// The rules.
    pub fn rules(&self) -> &[NameRule] {
        &self.rules
    }

    /// Rules matching `rdns`'s chosen name, honouring forward-confirmation requirements.
    pub fn apply(&self, rdns: &ReverseDns) -> Vec<NameRuleHit> {
        let Some(name) = rdns.name.as_deref() else {
            return Vec::new();
        };
        self.matches(name, rdns.forward_confirmed)
    }

    /// Rules matching `name`.
    pub fn matches(&self, name: &str, forward_confirmed: bool) -> Vec<NameRuleHit> {
        if self.rules.is_empty() || name.len() > 253 {
            return Vec::new();
        }
        self.set
            .matches(name)
            .into_iter()
            .filter_map(|i| self.rules.get(i))
            .filter(|r| forward_confirmed || !r.require_forward_confirmed)
            .map(|r| NameRuleHit {
                rule: r.name.clone(),
                class: r.class,
                label: r.label.clone(),
                name: name.to_owned(),
            })
            .collect()
    }
}

/// A scripted [`Resolver`] for tests: fixed answers, optional delay, call counters.
#[derive(Debug, Default)]
pub struct MockResolver {
    ptr: parking_lot::Mutex<std::collections::HashMap<IpAddr, Result<Vec<String>, ResolveError>>>,
    fwd: parking_lot::Mutex<std::collections::HashMap<String, Result<Vec<IpAddr>, ResolveError>>>,
    delay: parking_lot::Mutex<Option<Duration>>,
    reverse_calls: std::sync::atomic::AtomicUsize,
    forward_calls: std::sync::atomic::AtomicUsize,
}

impl MockResolver {
    /// An empty resolver: every query answers [`ResolveError::NotFound`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the PTR answer for `ip`.
    pub fn set_ptr(&self, ip: IpAddr, answer: Result<Vec<String>, ResolveError>) -> &Self {
        self.ptr.lock().insert(ip, answer);
        self
    }

    /// Sets the A/AAAA answer for `name` (lower case, no trailing dot).
    pub fn set_forward(&self, name: &str, answer: Result<Vec<IpAddr>, ResolveError>) -> &Self {
        self.fwd.lock().insert(name.to_owned(), answer);
        self
    }

    /// Delays every answer (uses Tokio time).
    pub fn set_delay(&self, delay: Option<Duration>) -> &Self {
        *self.delay.lock() = delay;
        self
    }

    /// Number of reverse queries made.
    pub fn reverse_calls(&self) -> usize {
        self.reverse_calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Number of forward queries made.
    pub fn forward_calls(&self) -> usize {
        self.forward_calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Resolver for MockResolver {
    fn reverse(&self, ip: IpAddr) -> BoxFuture<'_, Result<Vec<String>, ResolveError>> {
        self.reverse_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let answer = self
            .ptr
            .lock()
            .get(&ip)
            .cloned()
            .unwrap_or(Err(ResolveError::NotFound));
        let delay = *self.delay.lock();
        Box::pin(async move {
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            answer
        })
    }

    fn forward<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, ResolveError>> {
        self.forward_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let answer = self
            .fwd
            .lock()
            .get(name)
            .cloned()
            .unwrap_or(Err(ResolveError::NotFound));
        let delay = *self.delay.lock();
        Box::pin(async move {
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            answer
        })
    }
}

impl<T: Resolver + ?Sized> Resolver for Arc<T> {
    fn reverse(&self, ip: IpAddr) -> BoxFuture<'_, Result<Vec<String>, ResolveError>> {
        (**self).reverse(ip)
    }

    fn forward<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<IpAddr>, ResolveError>> {
        (**self).forward(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    #[test]
    fn sanitize() {
        assert_eq!(
            sanitize_dns_name("Host-1.Example.NET."),
            Some("host-1.example.net".into())
        );
        assert_eq!(
            sanitize_dns_name("_dmarc.example"),
            Some("_dmarc.example".into())
        );
        assert_eq!(sanitize_dns_name(""), None);
        assert_eq!(sanitize_dns_name("a..b"), None);
        assert_eq!(sanitize_dns_name("bad name.example"), None);
        assert_eq!(sanitize_dns_name("x\u{0}.example"), None);
        assert_eq!(sanitize_dns_name(&"a".repeat(64)), None);
        assert_eq!(sanitize_dns_name(&format!("{}.b", "a.".repeat(130))), None);
    }

    #[tokio::test]
    async fn forward_confirmation() {
        let env = TestEnv::default();
        let r = MockResolver::new();
        r.set_ptr(
            ip("192.0.2.10"),
            Ok(vec!["Scan-7.Research.Example.".into()]),
        );
        r.set_forward("scan-7.research.example", Ok(vec![ip("192.0.2.10")]));
        r.set_ptr(ip("192.0.2.11"), Ok(vec!["scan-8.research.example".into()]));
        r.set_forward("scan-8.research.example", Ok(vec![ip("198.51.100.1")]));
        let cfg = RdnsConfig::default();

        let ok = resolve(&r, &cfg, &env, ip("192.0.2.10"), None).await;
        assert_eq!(ok.name.as_deref(), Some("scan-7.research.example"));
        assert!(ok.forward_confirmed);
        assert_eq!(ok.status, RdnsStatus::Resolved);

        let mismatch = resolve(&r, &cfg, &env, ip("192.0.2.11"), None).await;
        assert_eq!(mismatch.name.as_deref(), Some("scan-8.research.example"));
        assert!(!mismatch.forward_confirmed);

        let none = resolve(&r, &cfg, &env, ip("192.0.2.12"), None).await;
        assert_eq!(none.status, RdnsStatus::NoName);
        assert_eq!(none.name, None);
    }

    #[tokio::test]
    async fn second_name_confirms_and_bad_names_are_rejected() {
        let env = TestEnv::default();
        let r = MockResolver::new();
        r.set_ptr(
            ip("2001:db8::5"),
            Ok(vec![
                "spoof.example".into(),
                "bad name\u{7}".into(),
                "real.example".into(),
            ]),
        );
        r.set_forward("real.example", Ok(vec![ip("2001:db8::5")]));
        let out = resolve(&r, &RdnsConfig::default(), &env, ip("2001:db8::5"), None).await;
        assert_eq!(out.name.as_deref(), Some("real.example"));
        assert!(out.forward_confirmed);
        assert_eq!(out.other_names, vec!["spoof.example".to_string()]);
        assert_eq!(out.rejected_names, vec!["bad name\\u{7}".to_string()]);
    }

    #[tokio::test]
    async fn hint_is_forward_checked_without_ptr_query() {
        let env = TestEnv::default();
        let r = MockResolver::new();
        r.set_forward("host.example", Ok(vec![ip("::ffff:192.0.2.9")]));
        let out = resolve(
            &r,
            &RdnsConfig::default(),
            &env,
            ip("192.0.2.9"),
            Some("HOST.example."),
        )
        .await;
        assert!(out.from_hint && out.forward_confirmed);
        assert_eq!(r.reverse_calls(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn timeouts_are_reported() {
        let env = TestEnv::default();
        let r = MockResolver::new();
        r.set_ptr(ip("192.0.2.1"), Ok(vec!["a.example".into()]));
        r.set_delay(Some(Duration::from_secs(30)));
        let cfg = RdnsConfig {
            query_timeout_ms: 100,
            ..RdnsConfig::default()
        };
        let out = resolve(&r, &cfg, &env, ip("192.0.2.1"), None).await;
        assert_eq!(out.status, RdnsStatus::TimedOut);
    }

    #[test]
    fn rules_require_confirmation_by_default() {
        let rules = NameRuleSet::new(vec![
            NameRule {
                name: "research".into(),
                pattern: r"^scan-\d+\.research\.example$".into(),
                class: ListClass::ResearchScanner,
                label: Some("Example Research".into()),
                require_forward_confirmed: true,
            },
            NameRule {
                name: "cloud-naming".into(),
                pattern: r"\.compute\.cloud\.example$".into(),
                class: ListClass::Hosting,
                label: None,
                require_forward_confirmed: false,
            },
        ])
        .expect("rules");
        assert_eq!(rules.matches("scan-1.research.example", true).len(), 1);
        assert!(rules.matches("scan-1.research.example", false).is_empty());
        let hits = rules.matches("vm-1.compute.cloud.example", false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].class, ListClass::Hosting);
        assert!(
            NameRuleSet::new(vec![NameRule {
                name: "bad".into(),
                pattern: "(".into(),
                class: ListClass::Other,
                label: None,
                require_forward_confirmed: true,
            }])
            .is_err()
        );
    }
}
