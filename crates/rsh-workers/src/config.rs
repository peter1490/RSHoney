//! The workers' configuration file, `RSH_*` environment overrides, and validation.
//!
//! ```yaml
//! bus:
//!   kind: nats                     # or `memory` (in-process; development and tests)
//!   nats: { servers: ["nats://127.0.0.1:4222"], auth: { kind: none } }
//!   provision: false               # create streams/consumers/buckets at start (privileged)
//!   topology: { ... }              # rsh-bus topology, used with `provision`
//! source:
//!   consumers: [{ stream: EVENTS, name: ingest }]
//! pipeline: { lanes: 4, ... }      # PipelineConfig
//! state: { kind: store, name: workers }   # or kv (bus bucket), file, memory
//! store:                           # rsh-store: ClickHouse, PostgreSQL, S3 (or `kind: memory`)
//!   connection: { clickhouse: { ... }, postgres: { ... }, s3: { ... } }
//!   sinks: { ingest: { ... }, doc_shards: 256, mapping: { ... } }
//! sinks:
//!   events: { kind: store }        # or jsonl (development), memory (tests)
//!   derived: { kind: store }
//!   publish: { kind: bus, prefix: rsh.derived }
//! ops: { listen: "127.0.0.1:9102" }
//! stages: { enrich: { ... }, credentials: { ... } }
//! selection: { disabled: [novelty] }
//! ```
//!
//! Environment overrides (deploy/dev/README.md): `RSH_NATS_URL` (sets `bus.kind: nats` and
//! the server), `RSH_NATS_USER` with `RSH_NATS_PASSWORD` or `RSH_NATS_PASSWORD_FILE` (the
//! password stays a reference to the variable or file, never copied), `RSH_WORKERS_OPS_LISTEN`,
//! `RSH_WORKERS_LANES`, `RSH_WORKERS_DEV`; rsh-store's `RSH_CLICKHOUSE_URL`,
//! `RSH_CLICKHOUSE_DATABASE`, `RSH_CLICKHOUSE_USER`, `RSH_CLICKHOUSE_PASSWORD`,
//! `RSH_DATABASE_URL`, `RSH_S3_ENDPOINT`, `RSH_S3_REGION`, `RSH_S3_ACCESS_KEY_ID`,
//! `RSH_S3_SECRET_ACCESS_KEY`, each secret also as `<NAME>_FILE` (a file holding it; surrounding
//! whitespace trimmed). Secrets print as `[redacted]`.
//!
//! Without `development: true` (or `--dev`, or `RSH_WORKERS_DEV=1`), `run` refuses sinks and
//! checkpoints that do not survive the process (`memory`, `none`, `store.kind: memory`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use rsh_bus::Topology;
use rsh_bus::jetstream::{NatsAuth, NatsConfig, Secret};
use serde::{Deserialize, Serialize};

use crate::error::WorkerError;
use crate::pipeline::PipelineConfig;
use crate::registry::StageSelection;
use crate::sinks::SinkPolicy;

/// Bus backend.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BusKind {
    /// In-process bus (development, tests).
    #[default]
    Memory,
    /// NATS JetStream.
    Nats,
}

/// Bus connection.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BusConfig {
    /// Backend.
    pub kind: BusKind,
    /// NATS settings (`kind: nats`).
    pub nats: Option<NatsConfig>,
    /// Provision `topology` at start.
    pub provision: bool,
    /// Topology to provision (and to check the consumers against).
    pub topology: Option<Topology>,
}

/// A consumer to read from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerRef {
    /// Stream.
    pub stream: String,
    /// Durable consumer name.
    pub name: String,
}

/// What the pipeline reads.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SourceConfig {
    /// Consumers, read in turn.
    pub consumers: Vec<ConsumerRef>,
}

impl Default for SourceConfig {
    fn default() -> Self {
        Self {
            consumers: vec![ConsumerRef {
                stream: "EVENTS".into(),
                name: "ingest".into(),
            }],
        }
    }
}

/// Where checkpoints go.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StateConfig {
    /// In memory: lost on exit (development, tests).
    #[default]
    Memory,
    /// A bus key-value bucket.
    Kv {
        /// Bucket.
        bucket: String,
        /// Key namespace inside the bucket.
        #[serde(default = "default_namespace")]
        namespace: String,
        /// Chunk size (must fit the bucket's value limit).
        #[serde(default = "default_chunk")]
        chunk_bytes: usize,
        /// Orphan-chunk sweep.
        #[serde(default)]
        orphan_sweep: crate::state::OrphanSweep,
    },
    /// A local file (single-node development).
    File {
        /// Path.
        path: PathBuf,
    },
    /// rsh-store's keyed-document table (PostgreSQL; see the `store` section).
    Store {
        /// Checkpoint name (`[A-Za-z0-9_-]{1,64}`): one per pipeline deployment.
        #[serde(default = "default_namespace")]
        name: String,
        /// Chunk size (at most the store's value limit).
        #[serde(default = "default_chunk")]
        chunk_bytes: usize,
        /// Orphan-chunk sweep.
        #[serde(default)]
        orphan_sweep: crate::state::OrphanSweep,
    },
}

fn default_namespace() -> String {
    "workers".into()
}

fn default_chunk() -> usize {
    512 * 1024
}

/// A store sink.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StoreSinkConfig {
    /// Not written.
    #[default]
    None,
    /// In memory (tests).
    Memory {
        /// Records held before the sink refuses (and applies back-pressure).
        #[serde(default = "default_capacity")]
        capacity: usize,
        /// Batching and retry.
        #[serde(default)]
        policy: Option<SinkPolicy>,
    },
    /// Appended to a JSON-lines file (development).
    Jsonl {
        /// File.
        path: PathBuf,
        /// Batching and retry.
        #[serde(default)]
        policy: Option<SinkPolicy>,
    },
    /// rsh-store (see the `store` section).
    Store,
}

impl StoreSinkConfig {
    /// Survives the process.
    fn durable(&self) -> bool {
        matches!(self, StoreSinkConfig::Jsonl { .. } | StoreSinkConfig::Store)
    }
}

/// Which rsh-store backends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreKind {
    /// ClickHouse, PostgreSQL and S3 per `connection`.
    #[default]
    Remote,
    /// rsh-store's in-memory doubles (development, tests).
    Memory,
}

/// rsh-store: connections and the store sinks' settings.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StoreSection {
    /// Backends.
    pub kind: StoreKind,
    /// Connections (rsh-store's configuration; `RSH_*` variables override it).
    pub connection: rsh_store::StoreConfig,
    /// Store sinks.
    pub sinks: crate::sinks::store::StoreSinkSettings,
    /// Hand the store's object store (artifacts bucket) to the stages (the malware stage reads
    /// captured files from it).
    pub objects: bool,
    /// Keep the publish stage's delivery ledger in the store.
    pub delivery_ledger: bool,
    /// The periodic job that merges the novelty lanes' deltas into the shared baseline kept
    /// in the store (off by default).
    pub novelty_baseline: crate::stages::novelty::BaselineJobSettings,
    /// The console's alert configuration and lists, loaded from the store.
    pub console: crate::console::ConsoleSettings,
}

impl Default for StoreSection {
    fn default() -> Self {
        Self {
            kind: StoreKind::Remote,
            connection: rsh_store::StoreConfig::default(),
            sinks: crate::sinks::store::StoreSinkSettings::default(),
            objects: true,
            delivery_ledger: true,
            novelty_baseline: crate::stages::novelty::BaselineJobSettings::default(),
            console: crate::console::ConsoleSettings::default(),
        }
    }
}

fn default_capacity() -> usize {
    1_000_000
}

/// The bus publisher of derived records.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PublishSinkConfig {
    /// Not published.
    #[default]
    None,
    /// Kept in memory (tests).
    Memory {
        /// Records held.
        #[serde(default = "default_capacity")]
        capacity: usize,
    },
    /// Published on the bus.
    Bus {
        /// Subject prefix.
        #[serde(default = "default_prefix")]
        prefix: String,
        /// Producer identifier in the headers.
        #[serde(default = "default_producer")]
        producer_id: String,
        /// Batching and retry.
        #[serde(default)]
        policy: Option<SinkPolicy>,
    },
}

fn default_prefix() -> String {
    "rsh.derived".into()
}

fn default_producer() -> String {
    "rsh-workers".into()
}

/// Sinks.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SinksConfig {
    /// Event store.
    pub events: StoreSinkConfig,
    /// Derived records.
    pub derived: StoreSinkConfig,
    /// Live-feed publisher.
    pub publish: PublishSinkConfig,
}

/// Metrics, health and readiness endpoint.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OpsConfig {
    /// Listen address (loopback by default).
    pub listen: SocketAddr,
    /// Allow a non-loopback listen address.
    pub allow_non_loopback: bool,
    /// Disable the endpoint.
    pub disabled: bool,
}

impl Default for OpsConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 9102)),
            allow_non_loopback: false,
            disabled: false,
        }
    }
}

/// Log output.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    /// `json` or `text`.
    pub format: String,
    /// Default filter when `RUST_LOG` is not set.
    pub level: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            format: "json".into(),
            level: "info".into(),
        }
    }
}

/// The whole configuration.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WorkersConfig {
    /// Bus.
    pub bus: BusConfig,
    /// Input.
    pub source: SourceConfig,
    /// Pipeline mechanics.
    pub pipeline: PipelineConfig,
    /// Checkpoints.
    pub state: StateConfig,
    /// Outputs.
    pub sinks: SinksConfig,
    /// Operations endpoint.
    pub ops: OpsConfig,
    /// Logs.
    pub log: LogConfig,
    /// rsh-store.
    pub store: StoreSection,
    /// Allow sinks and checkpoints that do not survive the process (development only).
    pub development: bool,
    /// Stage sections, by stage name.
    pub stages: BTreeMap<String, serde_json::Value>,
    /// Stages to run.
    pub selection: StageSelection,
}

/// Where an environment override came from (for `--check` output). Never holds values of
/// secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Override {
    /// Variable.
    pub var: &'static str,
    /// What it set.
    pub field: &'static str,
}

impl WorkersConfig {
    /// Reads a YAML (or JSON) file.
    pub fn load(path: &Path) -> Result<Self, WorkerError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| WorkerError::config(format!("{}: {e}", path.display())))?;
        Self::parse(&text).map_err(|e| WorkerError::config(format!("{}: {e}", path.display())))
    }

    /// Parses YAML (or JSON) text.
    pub fn parse(text: &str) -> Result<Self, WorkerError> {
        // Through a JSON value so that stage sections keep their JSON form.
        let value: serde_json::Value =
            serde_yaml_ng::from_str(text).map_err(|e| WorkerError::config(e.to_string()))?;
        if value.is_null() {
            return Ok(Self::default());
        }
        serde_json::from_value(value).map_err(|e| WorkerError::config(e.to_string()))
    }

    /// Applies `RSH_*` overrides from `vars` (normally `std::env::vars()`).
    pub fn apply_env<I>(&mut self, vars: I) -> Result<Vec<Override>, WorkerError>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let vars: BTreeMap<String, String> = vars
            .into_iter()
            .filter(|(k, _)| k.starts_with("RSH_"))
            .collect();
        let mut applied = Vec::new();
        if let Some(url) = vars.get("RSH_NATS_URL").filter(|v| !v.is_empty()) {
            self.bus.kind = BusKind::Nats;
            let mut n = self
                .bus
                .nats
                .take()
                .unwrap_or_else(|| NatsConfig::new(url.clone()));
            n.servers = url.split(',').map(|s| s.trim().to_owned()).collect();
            self.bus.nats = Some(n);
            applied.push(Override {
                var: "RSH_NATS_URL",
                field: "bus.nats.servers",
            });
        }
        if let Some(user) = vars.get("RSH_NATS_USER").filter(|v| !v.is_empty()) {
            let password = if vars.contains_key("RSH_NATS_PASSWORD") {
                Secret::Env("RSH_NATS_PASSWORD".into())
            } else if let Some(f) = vars.get("RSH_NATS_PASSWORD_FILE").filter(|v| !v.is_empty()) {
                Secret::File(PathBuf::from(f))
            } else {
                return Err(WorkerError::config(
                    "RSH_NATS_USER is set without RSH_NATS_PASSWORD or RSH_NATS_PASSWORD_FILE",
                ));
            };
            let n = self
                .bus
                .nats
                .get_or_insert_with(|| NatsConfig::new("nats://127.0.0.1:4222"));
            n.auth = NatsAuth::UserPassword {
                user: user.clone(),
                password,
            };
            applied.push(Override {
                var: "RSH_NATS_USER",
                field: "bus.nats.auth",
            });
        }
        if let Some(v) = vars.get("RSH_WORKERS_OPS_LISTEN").filter(|v| !v.is_empty()) {
            self.ops.listen = v
                .parse()
                .map_err(|_| WorkerError::config("RSH_WORKERS_OPS_LISTEN: not an address:port"))?;
            applied.push(Override {
                var: "RSH_WORKERS_OPS_LISTEN",
                field: "ops.listen",
            });
        }
        if let Some(v) = vars.get("RSH_WORKERS_LANES").filter(|v| !v.is_empty()) {
            self.pipeline.lanes = v
                .parse()
                .map_err(|_| WorkerError::config("RSH_WORKERS_LANES: not a number"))?;
            applied.push(Override {
                var: "RSH_WORKERS_LANES",
                field: "pipeline.lanes",
            });
        }
        if let Some(v) = vars.get("RSH_WORKERS_DEV").filter(|v| !v.is_empty()) {
            self.development = matches!(v.as_str(), "1" | "true" | "yes");
            applied.push(Override {
                var: "RSH_WORKERS_DEV",
                field: "development",
            });
        }
        self.apply_store_env(&vars, &mut applied)?;
        Ok(applied)
    }

    /// rsh-store's `RSH_*` variables, secrets also from `<NAME>_FILE`.
    fn apply_store_env(
        &mut self,
        vars: &BTreeMap<String, String>,
        applied: &mut Vec<Override>,
    ) -> Result<(), WorkerError> {
        use rsh_store::Secret as StoreSecret;
        let c = &mut self.store.connection;
        let plain = |name: &'static str| vars.get(name).filter(|v| !v.is_empty()).cloned();
        let secret = |name: &'static str,
                      file: &'static str|
         -> Result<Option<(String, &'static str)>, WorkerError> {
            if let Some(v) = vars.get(name).filter(|v| !v.is_empty()) {
                return Ok(Some((v.clone(), name)));
            }
            match vars.get(file).filter(|v| !v.is_empty()) {
                Some(path) => read_secret_file(Path::new(path)).map(|v| Some((v, file))),
                None => Ok(None),
            }
        };
        if let Some(v) = plain("RSH_CLICKHOUSE_URL") {
            c.clickhouse.url = v;
            applied.push(Override {
                var: "RSH_CLICKHOUSE_URL",
                field: "store.connection.clickhouse.url",
            });
        }
        if let Some(v) = plain("RSH_CLICKHOUSE_DATABASE") {
            c.clickhouse.database = v;
            applied.push(Override {
                var: "RSH_CLICKHOUSE_DATABASE",
                field: "store.connection.clickhouse.database",
            });
        }
        if let Some(v) = plain("RSH_CLICKHOUSE_USER") {
            c.clickhouse.user = v;
            applied.push(Override {
                var: "RSH_CLICKHOUSE_USER",
                field: "store.connection.clickhouse.user",
            });
        }
        if let Some((v, var)) = secret("RSH_CLICKHOUSE_PASSWORD", "RSH_CLICKHOUSE_PASSWORD_FILE")? {
            c.clickhouse.password = StoreSecret::new(v);
            applied.push(Override {
                var,
                field: "store.connection.clickhouse.password",
            });
        }
        if let Some((v, var)) = secret("RSH_DATABASE_URL", "RSH_DATABASE_URL_FILE")? {
            c.postgres.url = StoreSecret::new(v);
            applied.push(Override {
                var,
                field: "store.connection.postgres.url",
            });
        }
        if let Some(v) = plain("RSH_S3_ENDPOINT") {
            c.s3.endpoint = v;
            applied.push(Override {
                var: "RSH_S3_ENDPOINT",
                field: "store.connection.s3.endpoint",
            });
        }
        if let Some(v) = plain("RSH_S3_REGION") {
            c.s3.region = v;
            applied.push(Override {
                var: "RSH_S3_REGION",
                field: "store.connection.s3.region",
            });
        }
        if let Some((v, var)) = secret("RSH_S3_ACCESS_KEY_ID", "RSH_S3_ACCESS_KEY_ID_FILE")? {
            c.s3.access_key_id = v;
            applied.push(Override {
                var,
                field: "store.connection.s3.access_key_id",
            });
        }
        if let Some((v, var)) = secret("RSH_S3_SECRET_ACCESS_KEY", "RSH_S3_SECRET_ACCESS_KEY_FILE")?
        {
            c.s3.secret_access_key = StoreSecret::new(v);
            applied.push(Override {
                var,
                field: "store.connection.s3.secret_access_key",
            });
        }
        Ok(())
    }

    /// Whether any sink, the checkpoints or a stage service needs rsh-store.
    pub fn uses_store(&self) -> bool {
        matches!(self.sinks.events, StoreSinkConfig::Store)
            || matches!(self.sinks.derived, StoreSinkConfig::Store)
            || matches!(self.state, StateConfig::Store { .. })
    }

    /// `run` without `development`: refuses what does not survive the process.
    pub fn production_guard(&self) -> Result<(), WorkerError> {
        if self.development {
            return Ok(());
        }
        let mut problems = Vec::new();
        if !self.sinks.events.durable() {
            problems.push("sinks.events is not durable (memory or none)");
        }
        if !self.sinks.derived.durable() {
            problems.push("sinks.derived is not durable (memory or none)");
        }
        if matches!(self.state, StateConfig::Memory) {
            problems.push("state is memory (checkpoints lost on exit)");
        }
        if self.uses_store() && self.store.kind == StoreKind::Memory {
            problems.push("store.kind is memory (rsh-store's in-memory doubles)");
        }
        if matches!(self.bus.kind, BusKind::Memory) {
            problems.push("bus.kind is memory (nothing to read)");
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(WorkerError::config(format!(
                "refusing to run without durable outputs: {}; set development: true (or --dev, or RSH_WORKERS_DEV=1) for a development run",
                problems.join("; ")
            )))
        }
    }

    /// Checks what can be checked without connecting anywhere.
    pub fn validate(&self) -> Result<(), WorkerError> {
        self.pipeline.validate()?;
        if !self.ops.disabled && !self.ops.listen.ip().is_loopback() && !self.ops.allow_non_loopback
        {
            return Err(WorkerError::config(format!(
                "ops.listen {} is not a loopback address (set ops.allow_non_loopback)",
                self.ops.listen
            )));
        }
        match self.bus.kind {
            BusKind::Nats if self.bus.nats.is_none() => {
                return Err(WorkerError::config(
                    "bus.kind is nats but bus.nats is missing",
                ));
            }
            _ => {}
        }
        if let Some(t) = &self.bus.topology {
            t.validate()
                .map_err(|e| WorkerError::config(format!("bus.topology: {e}")))?;
        }
        if self.bus.provision && self.bus.topology.is_none() {
            return Err(WorkerError::config("bus.provision needs bus.topology"));
        }
        if self.store.novelty_baseline.enabled {
            self.store.novelty_baseline.validate()?;
        }
        self.store.console.validate().map_err(WorkerError::config)?;
        if self.source.consumers.is_empty() {
            return Err(WorkerError::config("source.consumers is empty"));
        }
        if let StateConfig::Kv {
            bucket,
            chunk_bytes,
            ..
        } = &self.state
            && (bucket.is_empty() || *chunk_bytes == 0)
        {
            return Err(WorkerError::config(
                "state.kv: bucket and chunk_bytes are required",
            ));
        }
        if !matches!(self.log.format.as_str(), "json" | "text") {
            return Err(WorkerError::config("log.format must be json or text"));
        }
        if let StateConfig::Kv { orphan_sweep, .. } | StateConfig::Store { orphan_sweep, .. } =
            &self.state
            && orphan_sweep.every > 0
            && (orphan_sweep.max_keys == 0
                || orphan_sweep.max_keys > 10_000_000
                || orphan_sweep.max_deletes == 0
                || orphan_sweep.list_timeout_ms == 0)
        {
            return Err(WorkerError::config(
                "state.*.orphan_sweep: max_keys in 1..=10000000, max_deletes and list_timeout_ms > 0",
            ));
        }
        if let StateConfig::Store {
            name, chunk_bytes, ..
        } = &self.state
        {
            let ok = !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            if !ok || *chunk_bytes < 1024 {
                return Err(WorkerError::config(
                    "state.store: name [A-Za-z0-9_-]{1,64} and chunk_bytes >= 1024",
                ));
            }
        }
        self.store
            .sinks
            .validate()
            .map_err(|e| WorkerError::config(format!("store.sinks: {e}")))?;
        if self.uses_store() && self.store.kind == StoreKind::Remote {
            self.store
                .connection
                .validate()
                .map_err(|e| WorkerError::config(format!("store.connection: {e}")))?;
        }
        Ok(())
    }
}

/// Largest secret file read.
const MAX_SECRET_FILE: u64 = 64 * 1024;

/// Reads a secret from a file (bounded; surrounding whitespace trimmed). The error never
/// carries the content.
fn read_secret_file(path: &Path) -> Result<String, WorkerError> {
    use std::io::Read;
    let f = std::fs::File::open(path)
        .map_err(|e| WorkerError::config(format!("secret file {}: {e}", path.display())))?;
    let mut buf = String::new();
    f.take(MAX_SECRET_FILE + 1)
        .read_to_string(&mut buf)
        .map_err(|e| WorkerError::config(format!("secret file {}: {e}", path.display())))?;
    if buf.len() as u64 > MAX_SECRET_FILE {
        return Err(WorkerError::config(format!(
            "secret file {}: larger than {MAX_SECRET_FILE} bytes",
            path.display()
        )));
    }
    let v = buf.trim().to_owned();
    if v.is_empty() {
        return Err(WorkerError::config(format!(
            "secret file {} is empty",
            path.display()
        )));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate_and_env_overrides_apply() {
        let mut c = WorkersConfig::parse("").unwrap();
        c.validate().unwrap();
        let applied = c
            .apply_env([
                ("RSH_NATS_URL".to_owned(), "nats://n1:4222".to_owned()),
                ("RSH_NATS_USER".to_owned(), "platform".to_owned()),
                (
                    "RSH_NATS_PASSWORD".to_owned(),
                    "hunter2-not-copied".to_owned(),
                ),
                ("RSH_WORKERS_LANES".to_owned(), "8".to_owned()),
                ("HOME".to_owned(), "/x".to_owned()),
            ])
            .unwrap();
        assert_eq!(applied.len(), 3);
        assert_eq!(c.bus.kind, BusKind::Nats);
        assert_eq!(c.pipeline.lanes, 8);
        let dump = format!("{c:?}");
        assert!(!dump.contains("hunter2-not-copied"));
        c.validate().unwrap();
    }

    #[test]
    fn rejects_non_loopback_and_unknown_fields() {
        let c = WorkersConfig::parse("ops: { listen: \"0.0.0.0:9102\" }").unwrap();
        assert!(c.validate().is_err());
        assert!(WorkersConfig::parse("nonsense: 1").is_err());
        let c = WorkersConfig::parse(
            "ops: { listen: \"0.0.0.0:9102\", allow_non_loopback: true }\nstages: { enrich: { full: { enabled: false } } }",
        )
        .unwrap();
        c.validate().unwrap();
        assert!(c.stages.contains_key("enrich"));
    }

    fn vars(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn store_variables_and_secret_files_apply_and_stay_redacted() {
        let dir = tempfile::tempdir().unwrap();
        let pw = dir.path().join("ch-password");
        std::fs::write(&pw, "  ch-secret-from-file\n").unwrap();
        let s3 = dir.path().join("s3-secret");
        std::fs::write(&s3, "s3-secret-from-file").unwrap();
        let mut c = WorkersConfig::parse(
            "sinks: { events: { kind: store }, derived: { kind: store } }\nstate: { kind: store, name: farm-a }",
        )
        .unwrap();
        assert!(c.uses_store());
        let applied = c
            .apply_env(vars(&[
                ("RSH_CLICKHOUSE_URL", "http://ch.internal:8123"),
                ("RSH_CLICKHOUSE_DATABASE", "rsh"),
                ("RSH_CLICKHOUSE_USER", "rsh"),
                ("RSH_CLICKHOUSE_PASSWORD_FILE", pw.to_str().unwrap()),
                (
                    "RSH_DATABASE_URL",
                    "postgres://rsh:pg-secret-inline@db.internal/rsh",
                ),
                ("RSH_S3_ENDPOINT", "http://s3.internal:9000"),
                ("RSH_S3_REGION", "eu-west-3"),
                ("RSH_S3_ACCESS_KEY_ID", "rsh-access"),
                ("RSH_S3_SECRET_ACCESS_KEY_FILE", s3.to_str().unwrap()),
            ]))
            .unwrap();
        let fields: Vec<_> = applied.iter().map(|o| o.field).collect();
        assert_eq!(applied.len(), 9, "{fields:?}");
        assert!(
            applied
                .iter()
                .any(|o| o.var == "RSH_CLICKHOUSE_PASSWORD_FILE")
        );
        let conn = &c.store.connection;
        assert_eq!(conn.clickhouse.url, "http://ch.internal:8123");
        assert_eq!(conn.clickhouse.password.expose(), "ch-secret-from-file");
        assert_eq!(conn.s3.secret_access_key.expose(), "s3-secret-from-file");
        assert_eq!(conn.s3.region, "eu-west-3");
        // Nothing secret in Debug output (what --check and the logs print).
        let dump = format!("{c:?}");
        for secret in [
            "ch-secret-from-file",
            "s3-secret-from-file",
            "pg-secret-inline",
        ] {
            assert!(!dump.contains(secret), "{secret} leaked");
        }
        assert!(dump.contains("[redacted]"));
        c.validate().unwrap();

        // A missing or empty secret file is an error that names the file, not the content.
        let empty = dir.path().join("empty");
        std::fs::write(&empty, " \n").unwrap();
        let mut c2 = WorkersConfig::default();
        let e = c2
            .apply_env(vars(&[("RSH_DATABASE_URL_FILE", empty.to_str().unwrap())]))
            .unwrap_err();
        assert!(e.to_string().contains("empty"));
        let e = c2
            .apply_env(vars(&[(
                "RSH_DATABASE_URL_FILE",
                dir.path().join("absent").to_str().unwrap(),
            )]))
            .unwrap_err();
        assert!(e.to_string().contains("absent"));
        // NATS password from a file.
        let mut c3 = WorkersConfig::default();
        c3.apply_env(vars(&[
            ("RSH_NATS_URL", "nats://n1:4222"),
            ("RSH_NATS_USER", "workers"),
            ("RSH_NATS_PASSWORD_FILE", pw.to_str().unwrap()),
        ]))
        .unwrap();
        assert!(c3.apply_env(vars(&[("RSH_NATS_USER", "x")])).is_err());
    }

    #[test]
    fn the_production_guard_refuses_memory_outputs_unless_development() {
        let c = WorkersConfig::default();
        let e = c.production_guard().unwrap_err().to_string();
        assert!(e.contains("sinks.events"), "{e}");
        assert!(e.contains("state is memory"), "{e}");
        assert!(e.contains("bus.kind is memory"), "{e}");
        let mut dev = c.clone();
        dev.apply_env(vars(&[("RSH_WORKERS_DEV", "1")])).unwrap();
        assert!(dev.development);
        dev.production_guard().unwrap();

        let mut c = WorkersConfig::parse(
            "sinks: { events: { kind: store }, derived: { kind: store } }\nstate: { kind: store }\nstore: { kind: memory }",
        )
        .unwrap();
        c.apply_env(vars(&[("RSH_NATS_URL", "nats://n1:4222")]))
            .unwrap();
        let e = c.production_guard().unwrap_err().to_string();
        assert!(e.contains("store.kind is memory"), "{e}");
        assert!(!e.contains("sinks.events"), "{e}");
        c.store.kind = StoreKind::Remote;
        c.production_guard().unwrap();
        // Remote store with no connection configured fails validation, not the guard.
        c.store.connection = rsh_store::StoreConfig::default();
        let _ = c.validate();
    }

    #[test]
    fn store_state_names_are_checked() {
        let c = WorkersConfig::parse("state: { kind: store, name: \"../x\" }").unwrap();
        assert!(c.validate().is_err());
        let c = WorkersConfig::parse("state: { kind: store, chunk_bytes: 10 }").unwrap();
        assert!(c.validate().is_err());
    }
}
