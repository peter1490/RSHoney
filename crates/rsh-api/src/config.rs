//! Configuration of the API: limits and lifetimes. Every limit is explicit and configurable.

use std::time::Duration;

use crate::list::ListLimits;

/// Limits of the live feed (server-sent events).
#[derive(Clone, Copy, Debug)]
pub struct StreamLimits {
    /// Events buffered per subscriber before it is marked lagging.
    pub buffer: usize,
    /// Subscribers in total.
    pub max_subscribers: usize,
    /// Subscribers per principal.
    pub max_per_principal: usize,
    /// Keep-alive comment interval.
    pub keepalive: Duration,
}

impl Default for StreamLimits {
    fn default() -> Self {
        Self {
            buffer: 256,
            max_subscribers: 64,
            max_per_principal: 4,
            keepalive: Duration::from_secs(15),
        }
    }
}

/// API configuration.
#[derive(Clone, Debug)]
pub struct ApiConfig {
    /// Largest request body.
    pub max_body_bytes: usize,
    /// Largest total size of request headers.
    pub max_header_bytes: usize,
    /// Most request headers.
    pub max_headers: usize,
    /// Longest path and query string.
    pub max_uri_bytes: usize,
    /// Time to receive the request head (server).
    pub header_read_timeout: Duration,
    /// Time to answer a request (body read included), streams excepted.
    pub request_timeout: Duration,
    /// Requests served at once; beyond, `503 overloaded`.
    pub max_concurrent_requests: usize,
    /// Open connections at once; beyond, new connections are closed.
    pub max_connections: usize,
    /// Sustained requests per second per principal.
    pub principal_rate: f64,
    /// Burst per principal.
    pub principal_burst: u32,
    /// Sustained unauthenticated or failed-authentication requests per second per address.
    pub anonymous_rate: f64,
    /// Burst per address.
    pub anonymous_burst: u32,
    /// Keys tracked by each rate limiter.
    pub rate_max_keys: usize,
    /// Sustained honeytoken reports per second per caller of the intake (`reportTokenTrips`),
    /// on top of the request rate.
    pub intake_rate: f64,
    /// Burst of honeytoken reports per caller.
    pub intake_burst: u32,
    /// Origins allowed by CORS (empty: CORS closed).
    pub cors_origins: Vec<String>,
    /// Send `Strict-Transport-Security` (when served behind TLS).
    pub hsts: bool,
    /// The public routes do not say what answers: every problem's `type` is `about:blank`,
    /// `/healthz` and `/readyz` answer without a body, and the public contract answers `404`.
    pub neutral_public: bool,
    /// Grace period for in-flight requests at shutdown.
    pub shutdown_grace: Duration,
    /// List limits.
    pub list: ListLimits,
    /// Live-feed limits.
    pub stream: StreamLimits,
    /// Longest API-key lifetime.
    pub api_key_max_lifetime: Duration,
    /// Longest named-grant lifetime.
    pub grant_max_lifetime: Duration,
    /// How old the record of what a person holds may be for a scheduled report to keep the
    /// internals they asked for.
    pub report_standing_max_age: Duration,
    /// Default lifetime of an approval request.
    pub approval_ttl: Duration,
    /// Longest lifetime of an approval request.
    pub approval_max_ttl: Duration,
    /// Longest node-credential lifetime.
    pub node_credential_max_lifetime: Duration,
    /// Longest suppression or mute rule.
    pub suppression_max_lifetime: Duration,
    /// Minimum interval between two `last_used_at` writes of a credential.
    pub credential_touch_interval: Duration,
}

const DAY: u64 = 24 * 3600;

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: 1024 * 1024,
            max_header_bytes: 32 * 1024,
            max_headers: 100,
            max_uri_bytes: 8 * 1024,
            header_read_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            max_concurrent_requests: 256,
            max_connections: 1024,
            principal_rate: 20.0,
            principal_burst: 200,
            anonymous_rate: 5.0,
            anonymous_burst: 30,
            rate_max_keys: 100_000,
            intake_rate: 20.0,
            intake_burst: 500,
            cors_origins: Vec::new(),
            hsts: false,
            neutral_public: false,
            shutdown_grace: Duration::from_secs(20),
            list: ListLimits::default(),
            stream: StreamLimits::default(),
            api_key_max_lifetime: Duration::from_secs(365 * DAY),
            grant_max_lifetime: Duration::from_secs(30 * DAY),
            report_standing_max_age: Duration::from_secs(30 * DAY),
            approval_ttl: Duration::from_secs(DAY),
            approval_max_ttl: Duration::from_secs(7 * DAY),
            node_credential_max_lifetime: Duration::from_secs(400 * DAY),
            suppression_max_lifetime: Duration::from_secs(90 * DAY),
            credential_touch_interval: Duration::from_secs(60),
        }
    }
}
