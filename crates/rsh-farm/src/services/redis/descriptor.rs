//! The Redis service descriptor: `descriptor("redis", <profile name>)`.
//!
//! It names every document the service loads; nothing an attacker can fingerprint is chosen
//! in code (rule R1). See `README.md` in this directory for an annotated example.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::dbcommon::{BasisName, FactSource};

/// Descriptor kind of the service descriptor.
pub const DESCRIPTOR_KIND: &str = "redis";
/// Descriptor kind of the engine persona (an `rsh_proto_redis::RedisPersona` document).
pub const PERSONA_KIND: &str = "redis-persona";
/// Descriptor kind of the keyspace seed (an `rsh_proto_redis::keyspace::SeedDescriptor`).
pub const SEED_KIND: &str = "redis-seed";
/// Kind of the kept items behind `kept` facts.
pub const KEPT_KIND: &str = "redis-fact";

/// The Redis service descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisDescriptor {
    /// Engine persona (descriptor kind `redis-persona`): banner, `HELLO`, `INFO` layout,
    /// command table, `CONFIG` values, error wording, limits, timeouts, pacing.
    pub persona: String,
    /// Keyspace seed (descriptor kind `redis-seed`); absent: the keyspace starts empty.
    #[serde(default)]
    pub seed: Option<String>,
    /// Values of the `${fact:<name>}` placeholders in the persona (an `INFO` line built from
    /// the decoy's facts, a run id kept per decoy).
    #[serde(default)]
    pub facts: BTreeMap<String, FactSource>,
    /// Bounds of the per-actor keyspace.
    pub keyspace: KeyspaceSpec,
    /// Node-side capture bounds (not visible to the client).
    #[serde(default)]
    pub capture: CaptureLimits,
    /// How answers are labelled in events (`rshoney.response.basis`).
    #[serde(default)]
    pub basis: BasisName,
}

/// Bounds of the per-actor keyspace.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyspaceSpec {
    /// Actors with an overlay in memory; the least recently used is dropped beyond this.
    pub max_actors: usize,
    /// Keys an actor may write or delete.
    pub max_keys: usize,
    /// Bytes an actor's overlay may hold.
    pub max_bytes: usize,
    /// How long a saved overlay is kept in the state store; absent: no expiry.
    #[serde(default)]
    pub keep_secs: Option<u64>,
    /// Largest saved overlay (JSON bytes); a larger one is not saved and is reported.
    pub max_saved_bytes: usize,
}

fn default_event_queue() -> usize {
    1024
}

fn default_queued_bytes() -> usize {
    32 << 20
}

fn default_file_bytes() -> usize {
    16 << 20
}

/// Node-side capture bounds.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureLimits {
    /// Events queued between the engine and the bus; past it events are dropped and counted.
    #[serde(default = "default_event_queue")]
    pub event_queue: usize,
    /// Captured content (would-be files) waiting to be stored, in bytes.
    #[serde(default = "default_queued_bytes")]
    pub max_queued_bytes: usize,
    /// Largest would-be file kept (the engine also caps it at `limits.max_persist_bytes`).
    #[serde(default = "default_file_bytes")]
    pub max_file_bytes: usize,
    /// How long a session waits for room in the event queue before it runs more commands, so
    /// that a flood does not drop its credentials, in milliseconds.
    #[serde(default = "crate::shared::pump::default_credential_wait_ms")]
    pub credential_wait_ms: u64,
}

impl Default for CaptureLimits {
    fn default() -> Self {
        Self {
            event_queue: default_event_queue(),
            max_queued_bytes: default_queued_bytes(),
            max_file_bytes: default_file_bytes(),
            credential_wait_ms: crate::shared::pump::default_credential_wait_ms(),
        }
    }
}

impl RedisDescriptor {
    /// Checks the bounds.
    pub fn validate(&self) -> Result<(), String> {
        let k = &self.keyspace;
        if k.max_actors == 0 || k.max_keys == 0 || k.max_bytes == 0 || k.max_saved_bytes == 0 {
            return Err("keyspace bounds must be greater than zero".into());
        }
        if self.capture.event_queue == 0 {
            return Err("capture.event_queue must be greater than zero".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::dbcommon::parse_yaml;
    use super::*;

    #[test]
    fn fixture_parses() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/svc-redis/illustrative-redis-service.yaml");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
        let d: RedisDescriptor = parse_yaml("fixture", &text).unwrap_or_else(|e| panic!("{e}"));
        assert!(d.validate().is_ok());
        assert!(!d.facts.is_empty());
    }

    #[test]
    fn unknown_fields_and_missing_bounds_are_refused() {
        let base = "persona: p\nkeyspace: { max_actors: 1, max_keys: 1, max_bytes: 1, max_saved_bytes: 1 }\n";
        assert!(parse_yaml::<RedisDescriptor>("d", base).is_ok());
        assert!(parse_yaml::<RedisDescriptor>("d", &format!("{base}banner: x\n")).is_err());
        assert!(parse_yaml::<RedisDescriptor>("d", "persona: p\n").is_err());
        let zero: RedisDescriptor = parse_yaml(
            "d",
            "persona: p\nkeyspace: { max_actors: 0, max_keys: 1, max_bytes: 1, max_saved_bytes: 1 }\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(zero.validate().is_err());
    }
}
