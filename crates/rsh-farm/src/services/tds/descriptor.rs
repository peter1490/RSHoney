//! The TDS service descriptor: `descriptor("tds", <profile name>)`.
//!
//! The descriptor names every document the client's view is built from and the bounds of the
//! service. Nothing has a default that a client could see: a missing document is a build
//! error naming it.
//!
//! ```yaml
//! persona: illustrative-tds-persona      # descriptor("tds-persona", …): the engine persona
//! exchanges: illustrative-tds-exchanges  # descriptor("tds-exchanges", …): recorded answers
//! classifier: shipped                    # or { descriptor: <name> } in "tds-heuristics"
//! facts:                                 # ${fact:<name>} placeholders in the persona
//!   server_name: { decoy_fact: host.name }
//! tls: { tls_persona: illustrative-modern, certificate: db }   # when the persona offers TLS
//! ntlm_persona: illustrative-standalone-server                # when the persona offers SSPI
//! captured:                              # answers to statements that would touch the host
//!   - name: command-shell
//!     categories: [command_execution]
//!     response: [ …token specs… ]
//! lockout: { max_accounts: 10000, max_entries: 64 }
//! capture: { event_queue: 1024, max_queued_bytes: 33554432, max_statement_bytes: 1048576 }
//! basis: synthetic
//! ```

use std::collections::BTreeMap;

use rsh_proto_tds::{Category, ResponseSource, TokenSpec};
use serde::Deserialize;

use super::dbcommon::{BasisName, FactSource};

/// Catalogue kind of the service descriptor.
pub const DESCRIPTOR_KIND: &str = "tds";
/// Catalogue kind of the engine persona.
pub const PERSONA_KIND: &str = "tds-persona";
/// Catalogue kind of the recorded exchanges.
pub const EXCHANGES_KIND: &str = "tds-exchanges";
/// Catalogue kind of a classification table.
pub const HEURISTICS_KIND: &str = "tds-heuristics";
/// Persistent-document kind of kept random facts.
pub const KEPT_KIND: &str = "tds-fact";

/// TLS named by the descriptor: a catalogue TLS persona and a certificate of the decoy persona.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsRef {
    /// Catalogue TLS persona.
    pub tls_persona: String,
    /// Certificate id in the decoy persona (or catalogue certificate name).
    pub certificate: String,
    /// Resumable TLS sessions kept for the listener (default 1024). Not visible to the
    /// client beyond what the TLS persona's session rules allow.
    #[serde(default)]
    pub session_cache: Option<usize>,
}

/// The statement classification table.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ClassifierRef {
    /// The engine's shipped heuristics (`rsh-proto-tds/descriptors/sql-heuristics.yaml`).
    Shipped,
    /// A table in the catalogue (`descriptor("tds-heuristics", name)`).
    Descriptor(String),
}

fn exact() -> ResponseSource {
    ResponseSource::Exact
}

/// The answer to statements of some categories that no recorded exchange knows.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedAnswer {
    /// Name, reported as the answer's rule.
    pub name: String,
    /// Categories it answers (any of them).
    pub categories: Vec<Category>,
    /// Token stream sent back.
    pub response: Vec<TokenSpec>,
    /// Source tag reported in events (default `exact`).
    #[serde(default = "exact")]
    pub source: ResponseSource,
}

/// Failed-login memory shared by the sessions of one surface (lockout).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockoutMemory {
    /// Accounts remembered.
    pub max_accounts: usize,
    /// Failures remembered per account.
    pub max_entries: usize,
}

fn default_event_queue() -> usize {
    1024
}

fn default_max_queued_bytes() -> usize {
    32 << 20
}

fn default_max_statement_bytes() -> usize {
    1 << 20
}

/// Bounds of the capture path (not visible to the client).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureLimits {
    /// Events queued between the engine and the bus.
    #[serde(default = "default_event_queue")]
    pub event_queue: usize,
    /// Bytes of captured content waiting to be stored.
    #[serde(default = "default_max_queued_bytes")]
    pub max_queued_bytes: usize,
    /// Bytes of one captured statement stored in the recording.
    #[serde(default = "default_max_statement_bytes")]
    pub max_statement_bytes: usize,
}

impl Default for CaptureLimits {
    fn default() -> Self {
        Self {
            event_queue: default_event_queue(),
            max_queued_bytes: default_max_queued_bytes(),
            max_statement_bytes: default_max_statement_bytes(),
        }
    }
}

/// `descriptor("tds", <profile name>)`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdsDescriptor {
    /// Engine persona (`tds-persona`).
    pub persona: String,
    /// Recorded exchanges (`tds-exchanges`).
    pub exchanges: String,
    /// Statement classification table.
    pub classifier: ClassifierRef,
    /// Facts written into the persona.
    #[serde(default)]
    pub facts: BTreeMap<String, FactSource>,
    /// TLS, required when the persona can answer with TLS (a surface `tls` block wins).
    #[serde(default)]
    pub tls: Option<TlsRef>,
    /// NTLM persona, required when the persona offers integrated authentication.
    #[serde(default)]
    pub ntlm_persona: Option<String>,
    /// Answers to captured statements, by category, in order.
    #[serde(default)]
    pub captured: Vec<CapturedAnswer>,
    /// Failed-login memory.
    pub lockout: LockoutMemory,
    /// Capture bounds.
    #[serde(default)]
    pub capture: CaptureLimits,
    /// Basis of answered requests.
    #[serde(default)]
    pub basis: BasisName,
}

impl TdsDescriptor {
    /// Rejects zero bounds, empty answers and answers that do not render.
    pub fn validate(&self) -> Result<(), String> {
        let c = &self.capture;
        if c.event_queue == 0 || c.max_queued_bytes == 0 || c.max_statement_bytes == 0 {
            return Err("capture bounds must be > 0".into());
        }
        if self.lockout.max_accounts == 0 || self.lockout.max_entries == 0 {
            return Err("lockout bounds must be > 0".into());
        }
        for a in &self.captured {
            if a.categories.is_empty() {
                return Err(format!("captured answer {} names no category", a.name));
            }
            rsh_proto_tds::spec::check(&a.response)
                .map_err(|e| format!("captured answer {}: {e}", a.name))?;
        }
        Ok(())
    }

    /// The first captured answer for one of `categories`.
    pub fn answer_for(&self, categories: &[Category]) -> Option<&CapturedAnswer> {
        self.captured
            .iter()
            .find(|a| a.categories.iter().any(|c| categories.contains(c)))
    }
}

/// Categories of statements that would run something on the host, touch its files, registry
/// or jobs, load code, or open a connection: their text is stored and they become command
/// events. Telemetry policy, not visible to the client.
pub const HOST_CATEGORIES: &[Category] = &[
    Category::CommandExecutionEnable,
    Category::CommandExecution,
    Category::AutomationProcedure,
    Category::FileProcedure,
    Category::RegistryProcedure,
    Category::AssemblyLoading,
    Category::ExtendedProcedureLoading,
    Category::BulkOperation,
    Category::JobCreation,
    Category::OutboundConnection,
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::tds::dbcommon::parse_yaml;

    fn fixture(name: &str) -> String {
        let path = format!(
            "{}/tests/fixtures/svc-tds/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    #[test]
    fn the_fixture_parses_and_validates() {
        let d: TdsDescriptor = parse_yaml("tds", &fixture("illustrative-tds-service.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
        d.validate().unwrap_or_else(|e| panic!("{e}"));
        assert!(d.tls.is_some());
        assert!(
            d.answer_for(&[Category::CommandExecution])
                .is_some_and(|a| a.name == "command-shell")
        );
        assert!(d.answer_for(&[Category::VersionQuery]).is_none());
    }

    #[test]
    fn unknown_fields_and_missing_documents_are_refused() {
        let base = "persona: p\nexchanges: e\nclassifier: shipped\nlockout: { max_accounts: 1, max_entries: 1 }\n";
        assert!(parse_yaml::<TdsDescriptor>("tds", base).is_ok());
        assert!(parse_yaml::<TdsDescriptor>("tds", &format!("{base}surprise: 1\n")).is_err());
        let no_exchanges =
            "persona: p\nclassifier: shipped\nlockout: { max_accounts: 1, max_entries: 1 }\n";
        assert!(parse_yaml::<TdsDescriptor>("tds", no_exchanges).is_err());
        let no_classifier =
            "persona: p\nexchanges: e\nlockout: { max_accounts: 1, max_entries: 1 }\n";
        assert!(parse_yaml::<TdsDescriptor>("tds", no_classifier).is_err());
        let d: TdsDescriptor = parse_yaml(
            "tds",
            "persona: p\nexchanges: e\nclassifier: { descriptor: mine }\nlockout: { max_accounts: 0, max_entries: 1 }\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(d.classifier, ClassifierRef::Descriptor("mine".into()));
        assert!(d.validate().is_err());
    }
}
