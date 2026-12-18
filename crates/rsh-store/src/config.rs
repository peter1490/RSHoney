//! Configuration of the three stores, deserialisable with serde and loadable from the `RSH_*`
//! environment variables of `deploy/dev/README.md`.
//!
//! Secrets (passwords, the database URL, the S3 secret key) are wrapped in [`Secret`], whose
//! `Debug` and `Serialize` print `[redacted]`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::retention::RetentionPolicy;

/// A secret string. `Debug`, `Display` and `Serialize` never reveal it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// Wraps a value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The secret value. Call only where it is handed to the backend.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether the value is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str("[redacted]")
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Secret)
    }
}

/// Configuration error.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// A required setting is missing.
    #[error("missing setting {0}")]
    Missing(&'static str),
    /// A setting has an unusable value.
    #[error("setting {name}: {message}")]
    Invalid {
        /// Setting name.
        name: &'static str,
        /// Why.
        message: String,
    },
}

/// Every setting of the persistence layer.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StoreConfig {
    /// Events store.
    pub clickhouse: ClickHouseConfig,
    /// State store.
    pub postgres: PostgresConfig,
    /// Object store.
    pub s3: S3Config,
    /// Retention periods (docs/06 §8).
    pub retention: RetentionPolicy,
}

/// Per-query limits of the events store. A query may ask for less, never for more.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct QueryLimits {
    /// Longest a query may run, milliseconds.
    pub max_execution_ms: u64,
    /// Most rows a search page or an aggregation may return.
    pub max_result_rows: u64,
    /// Widest time range a search may cover, days.
    pub max_range_days: u32,
    /// Most nodes in a filter tree.
    pub max_filter_nodes: usize,
    /// Deepest filter tree.
    pub max_filter_depth: usize,
    /// Longest string value in a filter, bytes.
    pub max_value_bytes: usize,
    /// Most values in one `in` / `has_any` list.
    pub max_list_values: usize,
    /// Most histogram buckets.
    pub max_buckets: u64,
    /// Most rows streamed by one export.
    pub max_export_rows: u64,
    /// Longest single row read from the backend, bytes (exports stream row by row).
    pub max_row_bytes: usize,
}

impl Default for QueryLimits {
    /// 30 s, 10 000 rows per page, 400 days, 256 filter nodes, depth 16, 64 KiB values, 1 000
    /// list values, 10 000 buckets, 10 million export rows, 16 MiB rows.
    fn default() -> Self {
        Self {
            max_execution_ms: 30_000,
            max_result_rows: 10_000,
            max_range_days: 400,
            max_filter_nodes: 256,
            max_filter_depth: 16,
            max_value_bytes: 64 << 10,
            max_list_values: 1_000,
            max_buckets: 10_000,
            max_export_rows: 10_000_000,
            max_row_bytes: 16 << 20,
        }
    }
}

/// Batched ingestion settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IngestConfig {
    /// Events waiting in the queue before `submit` waits (back-pressure).
    pub queue_capacity: usize,
    /// Rows per insert.
    pub max_batch_rows: usize,
    /// Approximate bytes per insert (sum of `event_json` lengths).
    pub max_batch_bytes: usize,
    /// Largest accepted event (`event_json` length).
    pub max_event_bytes: usize,
    /// Longest a non-full batch waits before it is written, milliseconds.
    pub linger_ms: u64,
    /// Attempts per batch on retryable errors before the batch is reported as failed.
    pub max_attempts: u32,
    /// First retry delay, milliseconds (doubles each attempt, with jitter).
    pub retry_base_ms: u64,
    /// Longest retry delay, milliseconds.
    pub retry_max_ms: u64,
}

impl Default for IngestConfig {
    /// 50 000 queued events, 10 000 rows or 16 MiB per insert, 1 MiB events, 500 ms linger,
    /// 8 attempts from 100 ms to 10 s.
    fn default() -> Self {
        Self {
            queue_capacity: 50_000,
            max_batch_rows: 10_000,
            max_batch_bytes: 16 << 20,
            max_event_bytes: 1 << 20,
            linger_ms: 500,
            max_attempts: 8,
            retry_base_ms: 100,
            retry_max_ms: 10_000,
        }
    }
}

/// Events store (ClickHouse, HTTP interface).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClickHouseConfig {
    /// Base URL of the HTTP interface (`RSH_CLICKHOUSE_URL`), `http://` or `https://`.
    pub url: String,
    /// Database (`RSH_CLICKHOUSE_DATABASE`).
    pub database: String,
    /// User (`RSH_CLICKHOUSE_USER`).
    pub user: String,
    /// Password (`RSH_CLICKHOUSE_PASSWORD`).
    pub password: Secret,
    /// Name of the events table.
    pub table: String,
    /// Connection timeout, milliseconds.
    pub connect_timeout_ms: u64,
    /// Whole-request timeout for inserts and DDL, milliseconds.
    pub request_timeout_ms: u64,
    /// Idle connections kept per host.
    pub max_idle_connections: usize,
    /// Read with `FINAL` so that re-delivered events are counted once (see README).
    pub dedup_on_read: bool,
    /// Extra PEM certificates trusted for `https://`, in addition to the web PKI roots.
    pub ca_pem: Option<String>,
    /// Per-query limits.
    pub limits: QueryLimits,
    /// Ingestion batching.
    pub ingest: IngestConfig,
    /// Storage policy of the events table (needed for a cold volume).
    pub storage_policy: Option<String>,
}

impl Default for ClickHouseConfig {
    fn default() -> Self {
        Self {
            url: "http://127.0.0.1:8123".into(),
            database: "rsh".into(),
            user: "default".into(),
            password: Secret::default(),
            table: "events".into(),
            connect_timeout_ms: 5_000,
            request_timeout_ms: 120_000,
            max_idle_connections: 16,
            dedup_on_read: true,
            ca_pem: None,
            limits: QueryLimits::default(),
            ingest: IngestConfig::default(),
            storage_policy: None,
        }
    }
}

/// State store (PostgreSQL).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PostgresConfig {
    /// Connection URL (`RSH_DATABASE_URL`), a secret because it carries the password.
    pub url: Secret,
    /// Largest pool size.
    pub max_connections: u32,
    /// Connections kept open.
    pub min_connections: u32,
    /// Longest wait for a pooled connection, milliseconds.
    pub acquire_timeout_ms: u64,
    /// `statement_timeout` set on every connection, milliseconds (0 = none).
    pub statement_timeout_ms: u64,
    /// Role assumed on every pooled connection (`SET ROLE`), so the store runs with the
    /// application privileges even when the login has more. The migrations create `rsh_app`
    /// (which may not update or delete the audit log); logins are made members of it. Empty:
    /// no `SET ROLE`.
    pub app_role: String,
}

impl Default for PostgresConfig {
    fn default() -> Self {
        Self {
            url: Secret::new("postgres://127.0.0.1:5432/rsh"),
            max_connections: 16,
            min_connections: 0,
            acquire_timeout_ms: 5_000,
            statement_timeout_ms: 30_000,
            app_role: "rsh_app".into(),
        }
    }
}

/// Server-side encryption requested on every object written.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum SseConfig {
    /// No encryption header (the bucket default applies).
    #[default]
    None,
    /// `x-amz-server-side-encryption: AES256`.
    S3,
    /// `x-amz-server-side-encryption: aws:kms`, with an optional key.
    Kms {
        /// KMS key identifier.
        key_id: Option<String>,
    },
}

/// Object-lock mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectLockMode {
    /// Users with a special permission can shorten retention.
    Governance,
    /// Nobody can shorten retention.
    Compliance,
}

/// Object-lock retention applied when an object is written (the bucket must have object lock
/// enabled).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectLockConfig {
    /// Mode.
    pub mode: ObjectLockMode,
    /// Days from the write.
    pub retain_days: u32,
}

/// Bucket names, one per object class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Buckets {
    /// Packet captures and TLS key logs.
    pub captures: String,
    /// Request and response bodies, files.
    pub artifacts: String,
    /// Malware samples.
    pub samples: String,
    /// Signed profile bundles.
    pub profiles: String,
}

impl Default for Buckets {
    /// The `S3_BUCKETS` of the development stack.
    fn default() -> Self {
        Self {
            captures: "rsh-captures".into(),
            artifacts: "rsh-artifacts".into(),
            samples: "rsh-samples".into(),
            profiles: "rsh-profiles".into(),
        }
    }
}

/// Object store (S3 API).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct S3Config {
    /// Endpoint (`RSH_S3_ENDPOINT`), `http://` or `https://`.
    pub endpoint: String,
    /// Region (`RSH_S3_REGION`).
    pub region: String,
    /// Access key (`RSH_S3_ACCESS_KEY_ID`).
    pub access_key_id: String,
    /// Secret key (`RSH_S3_SECRET_ACCESS_KEY`).
    pub secret_access_key: Secret,
    /// Path-style addressing (`endpoint/bucket/key`); virtual-host style when false.
    pub path_style: bool,
    /// Buckets.
    pub buckets: Buckets,
    /// Prefix of every key (may be empty).
    pub key_prefix: String,
    /// Server-side encryption.
    pub sse: SseConfig,
    /// Object-lock retention on write.
    pub object_lock: Option<ObjectLockConfig>,
    /// Send `x-amz-checksum-sha256` so the server verifies the bytes it receives.
    pub send_checksum: bool,
    /// Objects at least this large are uploaded in parts.
    pub multipart_threshold: u64,
    /// Part size, bytes (S3 minimum 5 MiB except the last part).
    pub part_size: u64,
    /// Largest object accepted.
    pub max_object_bytes: u64,
    /// Largest object `get` returns in memory (use `get_stream` above it).
    pub max_in_memory_bytes: u64,
    /// Connection timeout, milliseconds.
    pub connect_timeout_ms: u64,
    /// Per-request timeout, milliseconds.
    pub request_timeout_ms: u64,
    /// Lifetime of presigned request URLs, seconds.
    pub presign_seconds: u64,
    /// Extra PEM certificates trusted for `https://`.
    pub ca_pem: Option<String>,
}

impl Default for S3Config {
    fn default() -> Self {
        Self {
            endpoint: "http://127.0.0.1:9900".into(),
            region: "us-east-1".into(),
            access_key_id: String::new(),
            secret_access_key: Secret::default(),
            path_style: true,
            buckets: Buckets::default(),
            key_prefix: String::new(),
            sse: SseConfig::None,
            object_lock: None,
            send_checksum: true,
            multipart_threshold: 16 << 20,
            part_size: 8 << 20,
            max_object_bytes: 5 << 30,
            max_in_memory_bytes: 64 << 20,
            connect_timeout_ms: 5_000,
            request_timeout_ms: 300_000,
            presign_seconds: 300,
            ca_pem: None,
        }
    }
}

/// Variables read by [`StoreConfig::from_env`].
pub const ENV_VARS: &[&str] = &[
    "RSH_CLICKHOUSE_URL",
    "RSH_CLICKHOUSE_DATABASE",
    "RSH_CLICKHOUSE_USER",
    "RSH_CLICKHOUSE_PASSWORD",
    "RSH_DATABASE_URL",
    "RSH_S3_ENDPOINT",
    "RSH_S3_REGION",
    "RSH_S3_ACCESS_KEY_ID",
    "RSH_S3_SECRET_ACCESS_KEY",
];

impl StoreConfig {
    /// Defaults overridden by the `RSH_*` variables of the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        let vars: BTreeMap<String, String> = ENV_VARS
            .iter()
            .filter_map(|k| std::env::var(k).ok().map(|v| ((*k).to_owned(), v)))
            .collect();
        Self::from_vars(&vars)
    }

    /// Defaults overridden by the `RSH_*` entries of `vars`.
    pub fn from_vars(vars: &BTreeMap<String, String>) -> Result<Self, ConfigError> {
        let mut c = StoreConfig::default();
        let get = |k: &str| vars.get(k).cloned();
        if let Some(v) = get("RSH_CLICKHOUSE_URL") {
            c.clickhouse.url = v;
        }
        if let Some(v) = get("RSH_CLICKHOUSE_DATABASE") {
            c.clickhouse.database = v;
        }
        if let Some(v) = get("RSH_CLICKHOUSE_USER") {
            c.clickhouse.user = v;
        }
        if let Some(v) = get("RSH_CLICKHOUSE_PASSWORD") {
            c.clickhouse.password = Secret::new(v);
        }
        if let Some(v) = get("RSH_DATABASE_URL") {
            c.postgres.url = Secret::new(v);
        }
        if let Some(v) = get("RSH_S3_ENDPOINT") {
            c.s3.endpoint = v;
        }
        if let Some(v) = get("RSH_S3_REGION") {
            c.s3.region = v;
        }
        if let Some(v) = get("RSH_S3_ACCESS_KEY_ID") {
            c.s3.access_key_id = v;
        }
        if let Some(v) = get("RSH_S3_SECRET_ACCESS_KEY") {
            c.s3.secret_access_key = Secret::new(v);
        }
        c.validate()?;
        Ok(c)
    }

    /// Checks values that would only fail later at connection time.
    pub fn validate(&self) -> Result<(), ConfigError> {
        check_http_url("clickhouse.url", &self.clickhouse.url)?;
        check_http_url("s3.endpoint", &self.s3.endpoint)?;
        check_identifier("clickhouse.database", &self.clickhouse.database)?;
        check_identifier("clickhouse.table", &self.clickhouse.table)?;
        if !self.postgres.app_role.is_empty() {
            check_identifier("postgres.app_role", &self.postgres.app_role)?;
        }
        if !self.postgres.url.expose().starts_with("postgres://")
            && !self.postgres.url.expose().starts_with("postgresql://")
        {
            return Err(ConfigError::Invalid {
                name: "postgres.url",
                message: "must start with postgres:// or postgresql://".into(),
            });
        }
        if self.s3.part_size < (5 << 20) {
            return Err(ConfigError::Invalid {
                name: "s3.part_size",
                message: "S3 parts are at least 5 MiB".into(),
            });
        }
        if self.clickhouse.ingest.max_batch_rows == 0 || self.clickhouse.ingest.queue_capacity == 0
        {
            return Err(ConfigError::Invalid {
                name: "clickhouse.ingest",
                message: "batch size and queue capacity must be positive".into(),
            });
        }
        self.retention
            .validate()
            .map_err(|message| ConfigError::Invalid {
                name: "retention",
                message,
            })
    }
}

fn check_http_url(name: &'static str, value: &str) -> Result<(), ConfigError> {
    let url = url::Url::parse(value).map_err(|e| ConfigError::Invalid {
        name,
        message: e.to_string(),
    })?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(ConfigError::Invalid {
            name,
            message: "must be an http:// or https:// URL with a host".into(),
        });
    }
    Ok(())
}

/// A SQL identifier this crate is willing to interpolate: `[a-z_][a-z0-9_]{0,62}`.
pub(crate) fn is_identifier(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn check_identifier(name: &'static str, value: &str) -> Result<(), ConfigError> {
    if is_identifier(value) {
        Ok(())
    } else {
        Err(ConfigError::Invalid {
            name,
            message: "must match [a-z_][a-z0-9_]{0,62}".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev_vars() -> BTreeMap<String, String> {
        [
            ("RSH_CLICKHOUSE_URL", "http://127.0.0.1:8123"),
            ("RSH_CLICKHOUSE_DATABASE", "rsh"),
            ("RSH_CLICKHOUSE_USER", "rsh"),
            ("RSH_CLICKHOUSE_PASSWORD", "dev-only-clickhouse"),
            (
                "RSH_DATABASE_URL",
                "postgres://rsh:dev-only-postgres@127.0.0.1:5432/rsh",
            ),
            ("RSH_S3_ENDPOINT", "http://127.0.0.1:9900"),
            ("RSH_S3_REGION", "us-east-1"),
            ("RSH_S3_ACCESS_KEY_ID", "rsh-dev-access-key"),
            ("RSH_S3_SECRET_ACCESS_KEY", "dev-only-s3-secret-key"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
    }

    #[test]
    fn from_dev_env_and_redaction() {
        let c = StoreConfig::from_vars(&dev_vars()).unwrap();
        assert_eq!(c.clickhouse.user, "rsh");
        assert_eq!(c.clickhouse.password.expose(), "dev-only-clickhouse");
        let debug = format!("{c:?}");
        for secret in [
            "dev-only-clickhouse",
            "dev-only-postgres",
            "dev-only-s3-secret-key",
        ] {
            assert!(!debug.contains(secret), "{secret} leaked in Debug");
        }
        let json = serde_json::to_string(&c).unwrap();
        assert!(!json.contains("dev-only"), "secret leaked in Serialize");
    }

    #[test]
    fn rejects_bad_values() {
        let mut v = dev_vars();
        v.insert("RSH_CLICKHOUSE_URL".into(), "ftp://x".into());
        assert!(StoreConfig::from_vars(&v).is_err());
        let mut v = dev_vars();
        v.insert("RSH_CLICKHOUSE_DATABASE".into(), "rsh; DROP".into());
        assert!(StoreConfig::from_vars(&v).is_err());
        let mut v = dev_vars();
        v.insert("RSH_DATABASE_URL".into(), "mysql://x".into());
        assert!(StoreConfig::from_vars(&v).is_err());
    }

    #[test]
    fn deserialises_with_defaults() {
        let c: StoreConfig =
            serde_json::from_str(r#"{"clickhouse":{"user":"u","password":"p"}}"#).unwrap();
        assert_eq!(c.clickhouse.user, "u");
        assert_eq!(c.clickhouse.password.expose(), "p");
        assert_eq!(c.clickhouse.table, "events");
        assert!(serde_json::from_str::<StoreConfig>(r#"{"bogus":1}"#).is_err());
    }

    #[test]
    fn empty_app_role_disables_set_role() {
        let mut c = StoreConfig::from_vars(&dev_vars()).unwrap();
        c.postgres.app_role = String::new();
        assert!(c.validate().is_ok());
        c.postgres.app_role = "rsh app".into();
        assert!(c.validate().is_err());
    }

    #[test]
    fn identifiers() {
        assert!(is_identifier("events"));
        assert!(is_identifier("_x1"));
        assert!(!is_identifier("Events"));
        assert!(!is_identifier("1x"));
        assert!(!is_identifier("a-b"));
        assert!(!is_identifier(""));
    }
}
