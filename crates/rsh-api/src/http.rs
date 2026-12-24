//! Cross-cutting HTTP layers: request identifiers, access log, security headers, request-size
//! limits, load shedding and rate limiting.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::header::{CACHE_CONTROL, HeaderName, HeaderValue};
use parking_lot::Mutex;
use rsh_base::Env;

use crate::app::AppState;
use crate::error::{ApiError, ErrorCode, NEUTRAL_PROBLEM, REQUEST_ID};
use crate::ids::RequestId;

/// Header carrying the request identifier (accepted from the client when well-formed).
pub const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

fn acceptable_request_id(v: &str) -> bool {
    (8..=64).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Whether feed consumers use this path: the plain list of a feed and the TAXII server. Every
/// answer on it, the router's own included, leaves the product unnamed.
fn partner_path(path: &str) -> bool {
    let taxii = path
        .strip_prefix(crate::modules::sharing::taxii::MOUNT)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    let feed_list = path
        .strip_prefix("/api/v1/feeds/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(_, rest)| rest == "list" || rest.starts_with("list/"));
    taxii || feed_list
}

/// What the operation middleware tells the access log (set on the response).
#[derive(Clone, Debug)]
pub struct AccessInfo {
    /// Principal identifier.
    pub principal: String,
    /// Operation id.
    pub operation: &'static str,
}

/// Outermost layer: assigns the request id, enforces URI and header size, sets security
/// headers, writes the access log (never headers, query strings or bodies).
pub async fn edge(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let cfg = state.config();
    let id = req
        .headers()
        .get(&REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|v| acceptable_request_id(v))
        .map(str::to_owned)
        .unwrap_or_else(|| RequestId::generate(state.env().as_ref()).to_string());
    let method = req.method().clone();
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_string());
    let started = state.env().monotonic();
    let uri_len = req
        .uri()
        .path()
        .len()
        .saturating_add(req.uri().query().map_or(0, str::len));
    let header_bytes: usize = req
        .headers()
        .iter()
        .map(|(k, v)| k.as_str().len().saturating_add(v.len()).saturating_add(4))
        .fold(0usize, usize::saturating_add);
    let rid = id.clone();
    let neutral = cfg.neutral_public || partner_path(req.uri().path());
    let served = NEUTRAL_PROBLEM.scope(neutral, async move {
        if uri_len > cfg.max_uri_bytes {
            return ApiError::new(ErrorCode::UriTooLong).into_response();
        }
        if header_bytes > cfg.max_header_bytes || req.headers().len() > cfg.max_headers {
            return ApiError::new(ErrorCode::HeadersTooLarge).into_response();
        }
        next.run(req).await
    });
    let mut resp = REQUEST_ID.scope(id.clone(), served).await;
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&rid) {
        h.insert(REQUEST_ID_HEADER, v);
    }
    for (k, v) in [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-resource-policy", "same-origin"),
        ("cross-origin-opener-policy", "same-origin"),
        ("permissions-policy", "()"),
    ] {
        h.insert(HeaderName::from_static(k), HeaderValue::from_static(v));
    }
    // A handler may set a stricter policy (downloads add `sandbox`); the default applies
    // otherwise.
    let csp = HeaderName::from_static("content-security-policy");
    if !h.contains_key(&csp) {
        h.insert(
            csp,
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
        );
    }
    if !h.contains_key(CACHE_CONTROL) {
        h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if cfg.hsts {
        h.insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    let (principal, operation) = resp
        .extensions()
        .get::<AccessInfo>()
        .map(|p| (p.principal.clone(), p.operation))
        .unwrap_or_else(|| ("-".into(), "-"));
    let elapsed = state.env().monotonic().saturating_sub(started);
    tracing::info!(
        target: "rsh_api::access",
        request_id = %rid,
        method = %method,
        operation,
        status = resp.status().as_u16(),
        duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        principal = %principal,
        peer = peer.as_deref().unwrap_or("-"),
        "request"
    );
    resp
}

/// Token-bucket rate limiter keyed by principal or address, with a bounded key table.
pub struct RateLimiter {
    rate_per_sec: f64,
    burst: f64,
    max_keys: usize,
    buckets: Mutex<HashMap<String, (f64, Duration)>>,
}

impl RateLimiter {
    /// `rate_per_sec` sustained, `burst` at once, at most `max_keys` tracked keys.
    pub fn new(rate_per_sec: f64, burst: u32, max_keys: usize) -> Self {
        Self {
            rate_per_sec: if rate_per_sec.is_finite() && rate_per_sec > 0.0 {
                rate_per_sec
            } else {
                1.0
            },
            burst: f64::from(burst.max(1)),
            max_keys: max_keys.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn refill(&self, tokens: f64, last: Duration, now: Duration) -> f64 {
        let dt = now.saturating_sub(last).as_secs_f64();
        (tokens + dt * self.rate_per_sec).min(self.burst)
    }

    /// Takes one token for `key`; `Err(seconds)` to wait when empty.
    pub fn take(&self, key: &str, env: &dyn Env) -> Result<(), u64> {
        let now = env.monotonic();
        let mut b = self.buckets.lock();
        if !b.contains_key(key) && b.len() >= self.max_keys {
            // Forget keys whose bucket has refilled: they are idle.
            let burst = self.burst;
            b.retain(|_, (t, last)| self.refill(*t, *last, now) < burst);
            if b.len() >= self.max_keys {
                return Err(1);
            }
        }
        let (tokens, last) = b.entry(key.to_owned()).or_insert((self.burst, now));
        let t = self.refill(*tokens, *last, now);
        if t >= 1.0 {
            *tokens = t - 1.0;
            *last = now;
            Ok(())
        } else {
            *tokens = t;
            *last = now;
            let wait = ((1.0 - t) / self.rate_per_sec).ceil();
            Err(if wait.is_finite() && wait >= 1.0 {
                wait as u64
            } else {
                1
            })
        }
    }

    /// True when `key` has at least one token (does not take it).
    pub fn has_token(&self, key: &str, env: &dyn Env) -> bool {
        let now = env.monotonic();
        self.buckets
            .lock()
            .get(key)
            .is_none_or(|(t, last)| self.refill(*t, *last, now) >= 1.0)
    }
}

/// 429 with `Retry-After`.
pub fn rate_limited(wait: u64) -> ApiError {
    ApiError::new(ErrorCode::RateLimited).retry_after(wait)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    #[test]
    fn bucket() {
        let env = TestEnv::new(1_767_225_600, 1);
        let l = RateLimiter::new(1.0, 2, 2);
        assert!(l.take("a", &env).is_ok());
        assert!(l.take("a", &env).is_ok());
        assert!(l.take("a", &env).is_err());
        env.advance(Duration::from_secs(1));
        assert!(l.take("a", &env).is_ok());
        assert!(l.take("b", &env).is_ok());
        // Table full of active keys: a third key is refused.
        assert!(l.take("c", &env).is_err());
        env.advance(Duration::from_secs(10));
        assert!(l.take("c", &env).is_ok());
    }

    #[test]
    fn request_ids() {
        assert!(acceptable_request_id("abcdefgh-123"));
        assert!(!acceptable_request_id("short"));
        assert!(!acceptable_request_id("has space in it"));
    }
}
