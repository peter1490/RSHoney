//! Reputation and intelligence providers.
//!
//! Every provider sits behind [`Provider`]: an async lookup of one address returning
//! normalised [`ProviderFacts`]. [`crate::Enricher`] wraps each provider in a guard that
//! enforces its [`ProviderPolicy`] (off by default; rate limit, daily quota, timeout,
//! circuit breaker) and never calls it for deny-listed or non-public addresses.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::lists::ListClass;

#[cfg(feature = "http-provider")]
pub mod http;
pub(crate) mod quota;

use self::quota::{DayUse, QuotaFile};

/// Terms that must never appear in anything sent to a provider.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PrivacyConfig {
    /// Case-insensitive substrings: organisation names and domains, decoy and persona
    /// identifier prefixes, internal host names.
    pub forbidden_terms: Vec<String>,
}

impl PrivacyConfig {
    /// The first forbidden term found in `text`, if any.
    pub fn violation(&self, text: &str) -> Option<&str> {
        let lower = text.to_lowercase();
        self.forbidden_terms
            .iter()
            .map(String::as_str)
            .filter(|t| !t.trim().is_empty())
            .find(|t| lower.contains(&t.to_lowercase()))
    }
}

/// Normalised verdict of a provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    Malicious,
    Suspicious,
    Benign,
    Unknown,
}

/// What a provider knows about an address, normalised.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ProviderFacts {
    pub classification: Option<Classification>,
    /// The provider's own verdict text, as returned.
    pub raw_classification: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub first_seen: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_seen: Option<OffsetDateTime>,
    /// Confidence in `[0, 1]`.
    pub confidence: Option<f64>,
    /// Link or identifier at the provider for an analyst to follow.
    pub reference: Option<String>,
    /// Network classes the provider asserts (Tor, VPN, hosting…).
    #[serde(default)]
    pub classes: Vec<ListClass>,
}

/// A provider's answer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub enum ProviderAnswer {
    Found {
        facts: ProviderFacts,
    },
    /// The provider has nothing on the address. Cached as a negative result.
    NotFound,
}

/// Errors from a provider call.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum ProviderError {
    #[error("timed out")]
    Timeout,
    #[error("HTTP status {status}")]
    Http { status: u16 },
    #[error("transport: {0}")]
    Transport(String),
    #[error("malformed response: {0}")]
    Malformed(String),
    #[error("response larger than {0} bytes")]
    TooLarge(usize),
    #[error("configuration: {0}")]
    Config(String),
}

/// A source of reputation or intelligence about addresses.
///
/// Implementations receive the address and nothing else, and must send nothing else.
pub trait Provider: Send + Sync + 'static {
    /// Name used in provenance and configuration.
    fn name(&self) -> &str;
    /// Looks up one address.
    fn lookup(&self, ip: IpAddr) -> BoxFuture<'_, Result<ProviderAnswer, ProviderError>>;
}

fn default_timeout_ms() -> u64 {
    3_000
}
fn default_rate() -> f64 {
    1.0
}
fn default_burst() -> u32 {
    5
}
fn default_breaker_failures() -> u32 {
    5
}
fn default_breaker_cooldown() -> u64 {
    300
}
fn default_ttl() -> u64 {
    24 * 3600
}
fn default_negative_ttl() -> u64 {
    6 * 3600
}

/// Limits and caching for one provider. Providers are off unless `enabled` is true.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProviderPolicy {
    #[serde(default)]
    pub enabled: bool,
    /// Whole-call timeout.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Sustained requests per second.
    #[serde(default = "default_rate")]
    pub rate_per_sec: f64,
    /// Requests allowed in a burst.
    #[serde(default = "default_burst")]
    pub burst: u32,
    /// Requests per UTC day; unlimited when absent.
    #[serde(default)]
    pub daily_quota: Option<u64>,
    /// Consecutive failures that open the circuit; 0 disables the breaker.
    #[serde(default = "default_breaker_failures")]
    pub breaker_failures: u32,
    /// How long the circuit stays open before one probe is let through.
    #[serde(default = "default_breaker_cooldown")]
    pub breaker_cooldown_secs: u64,
    /// Cache lifetime of a found answer.
    #[serde(default = "default_ttl")]
    pub ttl_secs: u64,
    /// Cache lifetime of a not-found answer.
    #[serde(default = "default_negative_ttl")]
    pub negative_ttl_secs: u64,
}

impl Default for ProviderPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            timeout_ms: default_timeout_ms(),
            rate_per_sec: default_rate(),
            burst: default_burst(),
            daily_quota: None,
            breaker_failures: default_breaker_failures(),
            breaker_cooldown_secs: default_breaker_cooldown(),
            ttl_secs: default_ttl(),
            negative_ttl_secs: default_negative_ttl(),
        }
    }
}

impl ProviderPolicy {
    /// Checks numeric sanity.
    pub fn validate(&self) -> Result<(), ProviderError> {
        if !self.rate_per_sec.is_finite() || self.rate_per_sec < 0.0 {
            return Err(ProviderError::Config(
                "rate_per_sec must be a finite, non-negative number".into(),
            ));
        }
        if self.timeout_ms == 0 {
            return Err(ProviderError::Config("timeout_ms must be positive".into()));
        }
        Ok(())
    }

    /// Cache lifetime for an answer.
    pub fn ttl_for(&self, answer: &ProviderAnswer) -> Duration {
        Duration::from_secs(match answer {
            ProviderAnswer::Found { .. } => self.ttl_secs,
            ProviderAnswer::NotFound => self.negative_ttl_secs,
        })
    }
}

/// Why no request was made to a provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SkipReason {
    /// The provider, or providers as a whole, are disabled.
    Disabled,
    /// The address is on a list whose class is never sent to providers (own ranges).
    DenyListed {
        list: String,
    },
    /// The address is private, loopback, link-local or otherwise not public.
    NonPublic,
    RateLimited,
    QuotaExhausted,
    CircuitOpen,
}

/// State of a provider's circuit breaker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

/// Health counters of one provider, for the pipeline's own health indicators.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderHealth {
    pub name: String,
    pub enabled: bool,
    pub breaker: BreakerState,
    pub consecutive_failures: u32,
    pub quota_used_today: u64,
    pub daily_quota: Option<u64>,
    pub requests: u64,
    pub failures: u64,
    pub skipped: u64,
}

#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    last: Duration,
}

impl TokenBucket {
    /// The level at `now`.
    fn level(&self, now: Duration, rate: f64, burst: f64) -> f64 {
        let elapsed = now.saturating_sub(self.last).as_secs_f64();
        let refill = elapsed * rate;
        if refill.is_finite() {
            (self.tokens + refill).min(burst)
        } else {
            self.tokens
        }
    }

    /// Whole calls that could be taken at `now`.
    fn available(&self, now: Duration, rate: f64, burst: f64) -> u64 {
        // A cast from a float saturates, and NaN or a negative level give 0.
        self.level(now, rate, burst).floor() as u64
    }

    fn try_take(&mut self, now: Duration, rate: f64, burst: f64) -> bool {
        self.tokens = self.level(now, rate, burst);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug)]
struct Breaker {
    state: BreakerState,
    failures: u32,
    open_until: Duration,
    probe_in_flight: bool,
}

impl Breaker {
    fn permits(&mut self, now: Duration) -> bool {
        match self.state {
            BreakerState::Closed => true,
            BreakerState::Open => {
                if now >= self.open_until {
                    self.state = BreakerState::HalfOpen;
                    self.probe_in_flight = false;
                    true
                } else {
                    false
                }
            }
            BreakerState::HalfOpen => !self.probe_in_flight,
        }
    }

    fn start(&mut self) {
        if self.state == BreakerState::HalfOpen {
            self.probe_in_flight = true;
        }
    }

    fn success(&mut self) {
        self.state = BreakerState::Closed;
        self.failures = 0;
        self.probe_in_flight = false;
    }

    fn failure(&mut self, now: Duration, threshold: u32, cooldown: Duration) {
        self.failures = self.failures.saturating_add(1);
        self.probe_in_flight = false;
        if threshold > 0 && (self.state == BreakerState::HalfOpen || self.failures >= threshold) {
            self.state = BreakerState::Open;
            self.open_until = now.saturating_add(cooldown);
        }
    }
}

#[derive(Debug)]
struct Limiter {
    bucket: TokenBucket,
    breaker: Breaker,
    quota_day: u64,
    quota_used: u64,
}

/// Outcome of one guarded call.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum CallOutcome {
    Answer(ProviderAnswer),
    Skipped(SkipReason),
    Failed(ProviderError),
}

/// A provider with its policy enforced.
pub(crate) struct GuardedProvider {
    provider: Arc<dyn Provider>,
    policy: ProviderPolicy,
    env: Arc<dyn Env>,
    limiter: Mutex<Limiter>,
    quota_file: Option<Arc<QuotaFile>>,
    requests: AtomicU64,
    failures: AtomicU64,
    skipped: AtomicU64,
}

impl GuardedProvider {
    pub(crate) fn new(
        provider: Arc<dyn Provider>,
        policy: ProviderPolicy,
        env: Arc<dyn Env>,
        quota_file: Option<Arc<QuotaFile>>,
    ) -> Self {
        let now = env.monotonic();
        let today = rsh_base::unix_seconds(env.as_ref()) / 86_400;
        // What an earlier run of the process used today.
        let used_today = quota_file
            .as_ref()
            .and_then(|f| f.get(provider.name()))
            .filter(|u| u.day == today)
            .map_or(0, |u| u.used);
        let burst = f64::from(policy.burst);
        Self {
            provider,
            limiter: Mutex::new(Limiter {
                bucket: TokenBucket {
                    tokens: burst,
                    last: now,
                },
                breaker: Breaker {
                    state: BreakerState::Closed,
                    failures: 0,
                    open_until: Duration::ZERO,
                    probe_in_flight: false,
                },
                quota_day: today,
                quota_used: used_today,
            }),
            quota_file,
            policy,
            env,
            requests: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            skipped: AtomicU64::new(0),
        }
    }

    pub(crate) fn name(&self) -> &str {
        self.provider.name()
    }

    pub(crate) fn policy(&self) -> &ProviderPolicy {
        &self.policy
    }

    /// How many calls the policy would admit now. Nothing is consumed or changed.
    pub(crate) fn admissible(&self) -> u64 {
        if !self.policy.enabled {
            return 0;
        }
        let now = self.env.monotonic();
        let day = rsh_base::unix_seconds(self.env.as_ref()) / 86_400;
        let l = self.limiter.lock();
        let breaker = match l.breaker.state {
            BreakerState::Closed => u64::MAX,
            BreakerState::Open => u64::from(now >= l.breaker.open_until),
            BreakerState::HalfOpen => u64::from(!l.breaker.probe_in_flight),
        };
        let used = if day == l.quota_day { l.quota_used } else { 0 };
        let quota = self
            .policy
            .daily_quota
            .map_or(u64::MAX, |q| q.saturating_sub(used));
        let tokens =
            l.bucket
                .available(now, self.policy.rate_per_sec, f64::from(self.policy.burst));
        breaker.min(quota).min(tokens)
    }

    fn admit(&self) -> Result<(), SkipReason> {
        if !self.policy.enabled {
            return Err(SkipReason::Disabled);
        }
        let now = self.env.monotonic();
        let day = rsh_base::unix_seconds(self.env.as_ref()) / 86_400;
        let mut l = self.limiter.lock();
        if day != l.quota_day {
            l.quota_day = day;
            l.quota_used = 0;
        }
        if !l.breaker.permits(now) {
            return Err(SkipReason::CircuitOpen);
        }
        if let Some(q) = self.policy.daily_quota
            && l.quota_used >= q
        {
            return Err(SkipReason::QuotaExhausted);
        }
        if !l
            .bucket
            .try_take(now, self.policy.rate_per_sec, f64::from(self.policy.burst))
        {
            return Err(SkipReason::RateLimited);
        }
        l.quota_used = l.quota_used.saturating_add(1);
        l.breaker.start();
        if let Some(f) = &self.quota_file
            && self.policy.daily_quota.is_some()
        {
            let used = DayUse {
                day: l.quota_day,
                used: l.quota_used,
            };
            f.note(self.provider.name(), used);
        }
        Ok(())
    }

    /// Writes the quota counts before a request that counts is sent.
    async fn keep_quota(&self) {
        let Some(file) = self.quota_file.clone() else {
            return;
        };
        if self.policy.daily_quota.is_none() {
            return;
        }
        let saved = tokio::task::spawn_blocking(move || file.save()).await;
        match saved {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!(error = %e, "provider quota file not written"),
            Err(e) => tracing::warn!(error = %e, "provider quota file not written"),
        }
    }

    /// How long the circuit stays closed to calls; `None` when it lets one through now.
    pub(crate) fn circuit_wait(&self) -> Option<Duration> {
        let now = self.env.monotonic();
        let l = self.limiter.lock();
        match l.breaker.state {
            BreakerState::Closed => None,
            BreakerState::Open => l
                .breaker
                .open_until
                .checked_sub(now)
                .filter(|w| !w.is_zero()),
            // A probe is out: its outcome is not known yet.
            BreakerState::HalfOpen => l.breaker.probe_in_flight.then_some(Duration::ZERO),
        }
    }

    /// Calls the provider if its policy allows it.
    pub(crate) async fn call(&self, ip: IpAddr) -> CallOutcome {
        if let Err(reason) = self.admit() {
            self.skipped.fetch_add(1, Ordering::Relaxed);
            return CallOutcome::Skipped(reason);
        }
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.keep_quota().await;
        let timeout = Duration::from_millis(self.policy.timeout_ms.max(1));
        let result = match tokio::time::timeout(timeout, self.provider.lookup(ip)).await {
            Ok(r) => r,
            Err(_) => Err(ProviderError::Timeout),
        };
        let now = self.env.monotonic();
        let mut l = self.limiter.lock();
        match result {
            Ok(answer) => {
                l.breaker.success();
                CallOutcome::Answer(answer)
            }
            Err(e) => {
                self.failures.fetch_add(1, Ordering::Relaxed);
                l.breaker.failure(
                    now,
                    self.policy.breaker_failures,
                    Duration::from_secs(self.policy.breaker_cooldown_secs),
                );
                tracing::debug!(provider = %self.provider.name(), error = %e, "provider lookup failed");
                CallOutcome::Failed(e)
            }
        }
    }

    pub(crate) fn health(&self) -> ProviderHealth {
        let l = self.limiter.lock();
        ProviderHealth {
            name: self.provider.name().to_owned(),
            enabled: self.policy.enabled,
            breaker: l.breaker.state,
            consecutive_failures: l.breaker.failures,
            quota_used_today: l.quota_used,
            daily_quota: self.policy.daily_quota,
            requests: self.requests.load(Ordering::Relaxed),
            failures: self.failures.load(Ordering::Relaxed),
            skipped: self.skipped.load(Ordering::Relaxed),
        }
    }
}

/// A scripted [`Provider`] for tests: per-address answers, a default answer, an optional
/// gate that holds calls until released, an optional delay, and call records.
pub struct MockProvider {
    name: String,
    answers: Mutex<std::collections::HashMap<IpAddr, Result<ProviderAnswer, ProviderError>>>,
    default: Mutex<Result<ProviderAnswer, ProviderError>>,
    gate: Option<Arc<tokio::sync::Semaphore>>,
    delay: Mutex<Option<Duration>>,
    calls: AtomicUsize,
    in_flight: AtomicUsize,
    seen: Mutex<Vec<IpAddr>>,
}

impl std::fmt::Debug for MockProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockProvider")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl MockProvider {
    /// A provider answering [`ProviderAnswer::NotFound`] to everything.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            answers: Mutex::new(std::collections::HashMap::new()),
            default: Mutex::new(Ok(ProviderAnswer::NotFound)),
            gate: None,
            delay: Mutex::new(None),
            calls: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            seen: Mutex::new(Vec::new()),
        }
    }

    /// A provider whose calls wait for a permit on the returned semaphore (initially none).
    pub fn gated(name: &str) -> (Self, Arc<tokio::sync::Semaphore>) {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let mut p = Self::new(name);
        p.gate = Some(Arc::clone(&gate));
        (p, gate)
    }

    /// Sets the answer for one address.
    pub fn set_answer(&self, ip: IpAddr, answer: Result<ProviderAnswer, ProviderError>) {
        self.answers.lock().insert(ip, answer);
    }

    /// Sets the answer for addresses without a specific one.
    pub fn set_default(&self, answer: Result<ProviderAnswer, ProviderError>) {
        *self.default.lock() = answer;
    }

    /// Delays every answer (Tokio time).
    pub fn set_delay(&self, delay: Option<Duration>) {
        *self.delay.lock() = delay;
    }

    /// Number of lookups started.
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// Number of lookups currently running.
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }

    /// Every address looked up, in order.
    pub fn seen(&self) -> Vec<IpAddr> {
        self.seen.lock().clone()
    }
}

impl Provider for MockProvider {
    fn name(&self) -> &str {
        &self.name
    }

    fn lookup(&self, ip: IpAddr) -> BoxFuture<'_, Result<ProviderAnswer, ProviderError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen.lock().push(ip);
        let answer = self
            .answers
            .lock()
            .get(&ip)
            .cloned()
            .unwrap_or_else(|| self.default.lock().clone());
        let delay = *self.delay.lock();
        let gate = self.gate.clone();
        Box::pin(async move {
            self.in_flight.fetch_add(1, Ordering::SeqCst);
            if let Some(g) = gate {
                // A closed semaphore releases everyone.
                let _permit = g.acquire().await;
            }
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            answer
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    fn guarded(policy: ProviderPolicy) -> (Arc<TestEnv>, Arc<MockProvider>, GuardedProvider) {
        let env = Arc::new(TestEnv::default());
        let mock = Arc::new(MockProvider::new("mock"));
        let g = GuardedProvider::new(mock.clone(), policy, env.clone(), None);
        (env, mock, g)
    }

    #[tokio::test]
    async fn disabled_by_default() {
        let (_env, mock, g) = guarded(ProviderPolicy::default());
        assert_eq!(
            g.call(ip("192.0.2.1")).await,
            CallOutcome::Skipped(SkipReason::Disabled)
        );
        assert_eq!(mock.calls(), 0);
    }

    #[tokio::test]
    async fn rate_limit_and_quota() {
        let (env, mock, g) = guarded(ProviderPolicy {
            enabled: true,
            rate_per_sec: 1.0,
            burst: 2,
            daily_quota: Some(4),
            ..ProviderPolicy::default()
        });
        assert!(matches!(
            g.call(ip("192.0.2.1")).await,
            CallOutcome::Answer(_)
        ));
        assert!(matches!(
            g.call(ip("192.0.2.2")).await,
            CallOutcome::Answer(_)
        ));
        assert_eq!(
            g.call(ip("192.0.2.3")).await,
            CallOutcome::Skipped(SkipReason::RateLimited)
        );
        env.advance(Duration::from_secs(1));
        assert!(matches!(
            g.call(ip("192.0.2.3")).await,
            CallOutcome::Answer(_)
        ));
        env.advance(Duration::from_secs(10));
        assert!(matches!(
            g.call(ip("192.0.2.4")).await,
            CallOutcome::Answer(_)
        ));
        assert_eq!(
            g.call(ip("192.0.2.5")).await,
            CallOutcome::Skipped(SkipReason::QuotaExhausted)
        );
        assert_eq!(mock.calls(), 4);
        env.advance(Duration::from_secs(86_400));
        assert!(matches!(
            g.call(ip("192.0.2.5")).await,
            CallOutcome::Answer(_)
        ));
        let h = g.health();
        assert_eq!(h.quota_used_today, 1);
        assert_eq!(h.requests, 5);
        assert_eq!(h.skipped, 2);
    }

    #[tokio::test]
    async fn breaker_opens_and_half_opens() {
        let (env, mock, g) = guarded(ProviderPolicy {
            enabled: true,
            burst: 100,
            breaker_failures: 2,
            breaker_cooldown_secs: 60,
            ..ProviderPolicy::default()
        });
        mock.set_default(Err(ProviderError::Http { status: 503 }));
        assert!(matches!(
            g.call(ip("192.0.2.1")).await,
            CallOutcome::Failed(_)
        ));
        assert!(matches!(
            g.call(ip("192.0.2.2")).await,
            CallOutcome::Failed(_)
        ));
        assert_eq!(
            g.call(ip("192.0.2.3")).await,
            CallOutcome::Skipped(SkipReason::CircuitOpen)
        );
        assert_eq!(g.health().breaker, BreakerState::Open);
        env.advance(Duration::from_secs(61));
        // Probe fails: open again.
        assert!(matches!(
            g.call(ip("192.0.2.4")).await,
            CallOutcome::Failed(_)
        ));
        assert_eq!(
            g.call(ip("192.0.2.5")).await,
            CallOutcome::Skipped(SkipReason::CircuitOpen)
        );
        env.advance(Duration::from_secs(61));
        mock.set_default(Ok(ProviderAnswer::NotFound));
        assert_eq!(
            g.call(ip("192.0.2.6")).await,
            CallOutcome::Answer(ProviderAnswer::NotFound)
        );
        assert_eq!(g.health().breaker, BreakerState::Closed);
        assert_eq!(mock.calls(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_counts_as_failure() {
        let (_env, mock, g) = guarded(ProviderPolicy {
            enabled: true,
            timeout_ms: 50,
            breaker_failures: 1,
            ..ProviderPolicy::default()
        });
        mock.set_delay(Some(Duration::from_secs(10)));
        assert_eq!(
            g.call(ip("192.0.2.1")).await,
            CallOutcome::Failed(ProviderError::Timeout)
        );
        assert_eq!(g.health().breaker, BreakerState::Open);
    }

    #[test]
    fn policy_validation() {
        assert!(ProviderPolicy::default().validate().is_ok());
        let bad = ProviderPolicy {
            rate_per_sec: f64::NAN,
            ..ProviderPolicy::default()
        };
        assert!(bad.validate().is_err());
    }
}
