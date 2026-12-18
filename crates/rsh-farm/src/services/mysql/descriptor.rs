//! The MySQL service descriptor: `descriptor("mysql", <profile name>)`.
//!
//! It names every document the service loads and carries the decisions that belong to the
//! decoy rather than to the product: how statements that would touch the host are answered
//! (`INTO OUTFILE`/`DUMPFILE`, `LOAD_FILE`, UDFs, plugins, outbound connections) and the
//! per-session limits. Every field is required unless marked optional; nothing an attacker
//! could fingerprint is chosen in code (rule R1). See `README.md` in this directory.

use rsh_proto_mysql::StatementClass;
use serde::Deserialize;

use super::sqlcommon::{BridgeLimits, TlsRef};

/// Descriptor kind of the service descriptor (`mysql/<profile name>`).
pub const KIND: &str = "mysql";
/// Descriptor kind of an engine persona (`rsh_proto_mysql::MyPersona`).
pub const KIND_PERSONA: &str = "mysql-persona";
/// Descriptor kind of a dialect (`rsh-mysql-exchanges/1`).
pub const KIND_DIALECT: &str = "mysql-dialect";
/// Descriptor kind of a statement-classification table (`rsh-sql-heuristics/1`).
pub const KIND_HEURISTICS: &str = "mysql-heuristics";

/// The MySQL service descriptor.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MyServiceDescriptor {
    /// Engine persona (`mysql-persona/<name>`).
    pub persona: String,
    /// Dialect: recorded exchanges answering the statements clients and scanners send
    /// (`mysql-dialect/<name>`).
    pub dialect: String,
    /// Classification table (`mysql-heuristics/<name>`). Optional: absent, the engine's
    /// shipped heuristics table is used (a mechanism, not a product profile).
    #[serde(default)]
    pub heuristics: Option<String>,
    /// TLS for the SSL request, when the surface has no `tls` block. TLS is offered exactly
    /// when one of the two names it; the persona must then list the `ssl` capability.
    #[serde(default)]
    pub tls: Option<TlsRef>,
    /// Statements that would touch the host on a real server.
    pub captured: CapturedSpec,
    /// Per-session limits.
    pub limits: SessionLimits,
    /// Event bridge bounds.
    pub bridge: BridgeLimits,
    /// Server-wide state shared by the decoy's connections, as one server process keeps it.
    /// Optional: absent, connection ids are drawn from the persona's range and no
    /// `caching_sha2_password` cache is kept (every login takes full authentication).
    #[serde(default)]
    pub server: Option<ServerState>,
}

/// What one MySQL server keeps across its connections, per decoy (kept across rebuilds of
/// the decoy, reset when the node restarts, as a server restart resets it).
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerState {
    /// The first connection id after a start; each connection takes the next one (MySQL
    /// 8.4: 9, the ids below belong to its background threads).
    pub first_connection_id: u32,
    /// Accounts the `caching_sha2_password` cache holds at most (persona
    /// `auth.fast_auth: cached`); `FLUSH PRIVILEGES` empties it.
    pub auth_cache_capacity: usize,
}

/// Which statements are stored as captured files and how they are answered.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedSpec {
    /// Classes whose statements are stored (the statement text, once per distinct text and
    /// session).
    pub store: Vec<StatementClass>,
    /// Longest statement text stored, in bytes.
    pub max_statement_bytes: usize,
    /// Most statements stored per session.
    pub max_per_session: usize,
    /// Answers, first match on any class; a statement no rule matches goes to the dialect.
    pub rules: Vec<CapturedRule>,
}

/// One answer rule.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedRule {
    /// Name, reported as the answer source (`captured:<id>`).
    pub id: String,
    /// Classes it answers.
    pub classes: Vec<StatementClass>,
    /// The answer.
    pub answer: CapturedAnswer,
}

/// What a captured statement gets, tagged by `kind` (`{ kind: error, key: … }`).
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CapturedAnswer {
    /// The persona error with this key. Variables: `name` (the first literal target the
    /// classifier found: path, library, host), `query` (the statement, cut).
    Error {
        /// Key in the persona's `errors`.
        key: String,
    },
    /// An OK packet.
    Ok {
        /// Affected rows.
        affected_rows: u64,
        /// Info text (empty: none).
        #[serde(default)]
        info: String,
    },
    /// Whatever the dialect records for the statement; the persona's miss answer otherwise.
    Recorded,
}

/// Per-session limits enforced by the service (the persona bounds packets, statements per
/// query, tokens, uploads, input bytes and session time).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionLimits {
    /// Most statements answered per session (each statement of a query, each prepare and
    /// each execute counts).
    pub max_statements: u64,
    /// Persona error sent when the limit is passed; the session then ends.
    pub statements_exceeded_error: String,
}

impl MyServiceDescriptor {
    /// Parses the YAML text.
    pub fn from_yaml(text: &str) -> Result<Self, String> {
        super::sqlcommon::parse_yaml(text)
    }

    /// Persona error keys the descriptor names, with where.
    pub fn error_keys(&self) -> Vec<(String, &str)> {
        let mut out = vec![(
            "limits.statements_exceeded_error".to_owned(),
            self.limits.statements_exceeded_error.as_str(),
        )];
        for (i, r) in self.captured.rules.iter().enumerate() {
            if let CapturedAnswer::Error { key } = &r.answer {
                out.push((format!("captured.rules[{i}].answer.key"), key.as_str()));
            }
        }
        out
    }

    /// Checks values serde cannot.
    pub fn validate(&self) -> Result<(), String> {
        if self.limits.max_statements == 0 {
            return Err("limits.max_statements: must be at least 1".into());
        }
        if self.captured.max_statement_bytes == 0 || self.captured.max_per_session == 0 {
            return Err(
                "captured: max_statement_bytes and max_per_session must be at least 1".into(),
            );
        }
        if self.bridge.event_queue == 0 {
            return Err("bridge.event_queue: must be at least 1".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for r in &self.captured.rules {
            if r.classes.is_empty() {
                return Err(format!("captured rule {}: no classes", r.id));
            }
            if !seen.insert(r.id.as_str()) {
                return Err(format!("captured rule {}: duplicate id", r.id));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/svc-mysql")
            .join(name);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    #[test]
    fn fixtures_parse_and_validate() {
        for name in [
            "illustrative-mysql-service.yaml",
            "illustrative-mysql-service-b.yaml",
        ] {
            let d = MyServiceDescriptor::from_yaml(&fixture(name))
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            d.validate().unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(!d.error_keys().is_empty());
        }
    }

    #[test]
    fn unknown_fields_missing_sections_and_bad_values_are_refused() {
        assert!(MyServiceDescriptor::from_yaml("persona: p\nbanner: x\n").is_err());
        assert!(MyServiceDescriptor::from_yaml("persona: p\ndialect: d\n").is_err());
        let mut d = MyServiceDescriptor::from_yaml(&fixture("illustrative-mysql-service.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
        d.limits.max_statements = 0;
        assert!(d.validate().is_err());
    }
}
