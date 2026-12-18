//! Process counters served at `/metrics` in the Prometheus text format (0.0.4), with the bus
//! publisher's health (`rsh_bus::prometheus_text`) when a publisher is attached
//! (`ApiBuilder::with_port::<rsh_bus::BusMetrics>`).
//!
//! The counters say how many operations were answered and with which status class, and how
//! many were refused before reaching a handler (authentication, rate limits, load shedding).
//! Nothing request-derived is used as a label: the label sets are fixed.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use http::StatusCode;

/// Counters of the API process.
#[derive(Debug, Default)]
pub struct ApiMetrics {
    by_class: [AtomicU64; 5],
    unauthenticated: AtomicU64,
    forbidden: AtomicU64,
    rate_limited: AtomicU64,
    overloaded: AtomicU64,
}

const CLASSES: [&str; 5] = ["1xx", "2xx", "3xx", "4xx", "5xx"];

impl ApiMetrics {
    /// Counts one answered operation.
    pub fn record(&self, status: StatusCode) {
        let class = usize::from(status.as_u16() / 100).saturating_sub(1);
        if let Some(c) = self.by_class.get(class) {
            c.fetch_add(1, Ordering::Relaxed);
        }
        let counter = match status {
            StatusCode::UNAUTHORIZED => Some(&self.unauthenticated),
            StatusCode::FORBIDDEN => Some(&self.forbidden),
            StatusCode::TOO_MANY_REQUESTS => Some(&self.rate_limited),
            StatusCode::SERVICE_UNAVAILABLE => Some(&self.overloaded),
            _ => None,
        };
        if let Some(c) = counter {
            c.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The counters, then the bus publisher's health when given.
    pub fn render(&self, operations: usize, bus: Option<&rsh_bus::HealthSnapshot>) -> String {
        let mut out = String::with_capacity(2048);
        let _ = writeln!(
            out,
            "# HELP rsh_api_responses_total Operations answered, by status class."
        );
        let _ = writeln!(out, "# TYPE rsh_api_responses_total counter");
        for (name, c) in CLASSES.iter().zip(self.by_class.iter()) {
            let _ = writeln!(
                out,
                "rsh_api_responses_total{{class=\"{name}\"}} {}",
                c.load(Ordering::Relaxed)
            );
        }
        let singles: [(&str, &str, &AtomicU64); 4] = [
            (
                "rsh_api_unauthenticated_total",
                "Operations answered 401.",
                &self.unauthenticated,
            ),
            (
                "rsh_api_forbidden_total",
                "Operations answered 403.",
                &self.forbidden,
            ),
            (
                "rsh_api_rate_limited_total",
                "Operations answered 429.",
                &self.rate_limited,
            ),
            (
                "rsh_api_unavailable_total",
                "Operations answered 503 (overload, a store or a port down).",
                &self.overloaded,
            ),
        ];
        for (name, help, c) in singles {
            let _ = writeln!(out, "# HELP {name} {help}");
            let _ = writeln!(out, "# TYPE {name} counter");
            let _ = writeln!(out, "{name} {}", c.load(Ordering::Relaxed));
        }
        let _ = writeln!(out, "# HELP rsh_api_operations Operations in the contract.");
        let _ = writeln!(out, "# TYPE rsh_api_operations gauge");
        let _ = writeln!(out, "rsh_api_operations {operations}");
        if let Some(s) = bus {
            out.push_str(&rsh_bus::prometheus_text(s, "rsh_api_bus", &[]));
        }
        out
    }
}
