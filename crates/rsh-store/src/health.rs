//! Health and schema-version reporting, common to the three stores.

use std::time::Duration;

use serde::Serialize;

use crate::observer::Backend;

/// Version of a store's schema as recorded in the store itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SchemaVersion {
    /// Component (`events`, `state`).
    pub component: String,
    /// Version number (events: layout version; state: latest migration).
    pub version: i64,
    /// Checksum of the applied DDL or of the latest migration.
    pub checksum: String,
}

/// Result of a health check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HealthReport {
    /// Backend checked.
    pub backend: &'static str,
    /// Whether it answered.
    pub reachable: bool,
    /// Recorded schema, when the store has one.
    pub schema: Option<SchemaVersion>,
    /// Whether the recorded schema is the one this code expects.
    pub schema_current: bool,
    /// Round-trip time of the check.
    pub latency_ms: u64,
    /// Error or remark.
    pub detail: Option<String>,
}

impl HealthReport {
    /// A report for `backend`.
    pub fn new(backend: Backend, latency: Duration) -> Self {
        Self {
            backend: backend.as_str(),
            reachable: false,
            schema: None,
            schema_current: false,
            latency_ms: u64::try_from(latency.as_millis()).unwrap_or(u64::MAX),
            detail: None,
        }
    }

    /// Reachable and on the expected schema.
    pub fn is_healthy(&self) -> bool {
        self.reachable && self.schema_current
    }
}
