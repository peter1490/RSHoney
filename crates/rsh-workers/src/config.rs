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
//! state: { kind: kv, bucket: rsh-workers-state, namespace: workers }
//! sinks:
//!   events: { kind: jsonl, path: /var/lib/rsh-workers/events.jsonl }
//!   derived: { kind: jsonl, path: /var/lib/rsh-workers/derived.jsonl }
//!   publish: { kind: bus, prefix: rsh.derived }
//! ops: { listen: "127.0.0.1:9102" }
//! stages: { enrich: { ... }, credentials: { ... } }
//! selection: { disabled: [novelty] }
//! ```
//!
//! Environment overrides (deploy/dev/README.md): `RSH_NATS_URL` (sets `bus.kind: nats` and
//! the server), `RSH_NATS_USER` with `RSH_NATS_PASSWORD` (the password stays a reference to
//! the variable, never copied), `RSH_WORKERS_OPS_LISTEN`, `RSH_WORKERS_LANES`.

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
    },
    /// A local file (single-node development).
    File {
        /// Path.
        path: PathBuf,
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
            if !vars.contains_key("RSH_NATS_PASSWORD") {
                return Err(WorkerError::config(
                    "RSH_NATS_USER is set without RSH_NATS_PASSWORD",
                ));
            }
            let n = self
                .bus
                .nats
                .get_or_insert_with(|| NatsConfig::new("nats://127.0.0.1:4222"));
            n.auth = NatsAuth::UserPassword {
                user: user.clone(),
                password: Secret::Env("RSH_NATS_PASSWORD".into()),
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
        Ok(applied)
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
        Ok(())
    }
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
}
