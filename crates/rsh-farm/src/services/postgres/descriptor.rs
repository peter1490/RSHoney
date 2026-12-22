//! The PostgreSQL service descriptor: `descriptor("postgres", <profile name>)`.
//!
//! It names every document the service loads and carries the decisions that belong to the
//! decoy rather than to the product: how statements that would touch the host are answered,
//! the per-session limits, and the per-actor state. Every field is required unless marked
//! optional; nothing an attacker could fingerprint is chosen in code (rule R1). See
//! `README.md` in this directory for an annotated example.

use std::collections::BTreeMap;

use rsh_proto_postgres::StatementClass;
use serde::Deserialize;

use super::sqlcommon::{BridgeLimits, TlsRef};

/// Descriptor kind of the service descriptor (`postgres/<profile name>`).
pub const KIND: &str = "postgres";
/// Descriptor kind of an engine persona (`rsh_proto_postgres::PgPersona`).
pub const KIND_PERSONA: &str = "postgres-persona";
/// Descriptor kind of a dialect (`rsh-pg-exchanges/1`).
pub const KIND_DIALECT: &str = "postgres-dialect";
/// Descriptor kind of a statement-classification table (`rsh-sql-heuristics/1`).
pub const KIND_HEURISTICS: &str = "postgres-heuristics";

/// The PostgreSQL service descriptor.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgServiceDescriptor {
    /// Engine persona (`postgres-persona/<name>`).
    pub persona: String,
    /// Dialect: recorded exchanges answering the statements clients and scanners send
    /// (`postgres-dialect/<name>`).
    pub dialect: String,
    /// Classification table (`postgres-heuristics/<name>`). Optional: absent, the engine's
    /// shipped heuristics table is used (a mechanism, not a product profile).
    #[serde(default)]
    pub heuristics: Option<String>,
    /// TLS for `SSLRequest` and direct TLS, when the surface has no `tls` block.
    #[serde(default)]
    pub tls: Option<TlsRef>,
    /// Answer to a `GSSENCRequest`. Absent: the engine persona's `tls.gssenc` applies.
    #[serde(default)]
    pub gss_encryption: Option<GssEncryption>,
    /// Statements that would touch the host on a real server.
    pub captured: CapturedSpec,
    /// Per-session limits.
    pub limits: SessionLimits,
    /// Per-actor state (tables an actor creates). Optional: absent, nothing is kept.
    #[serde(default)]
    pub actor_state: Option<ActorStateSpec>,
    /// Event bridge bounds.
    pub bridge: BridgeLimits,
    /// NTLM persona (`ntlm-persona/<name>`) that runs the NTLM and SPNEGO tokens of the
    /// persona's `gss` and `sspi` authentication rules. Optional: absent, the first token is
    /// captured and the credential policy decides on it alone.
    #[serde(default)]
    pub ntlm_persona: Option<String>,
    /// Most sessions of the surface whose backend key is registered at once, so that a
    /// `CancelRequest` on another connection reaches the session it names (acted upon only
    /// when the persona defines `query_canceled`). Not visible to the client.
    #[serde(default = "default_cancel_keys")]
    pub cancel_keys: usize,
}

fn default_cancel_keys() -> usize {
    4096
}

/// How a `GSSENCRequest` is answered, in place of the engine persona's `tls.gssenc`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case", deny_unknown_fields)]
pub enum GssEncryption {
    /// The single byte `N`, then the startup continues (persona `tls.gssenc: refuse`).
    Refuse,
    /// The single byte `G`; the engine takes the client's first token (a credential) and
    /// closes, as there is no GSSAPI acceptor (persona `tls.gssenc: accept`).
    Accept {
        /// Largest token accepted; longer ones close at once.
        max_token_bytes: u32,
    },
    /// Close the connection without a word (first packet only; the engine cannot do it).
    Close,
    /// Send these exact bytes (hex; for example an old server's `ErrorResponse`), then close
    /// (first packet only; the engine cannot do it).
    Reply {
        /// The bytes, hex.
        reply_hex: String,
    },
}

/// Statements in the "host interaction" classes: captured and answered as described, never
/// acted on.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedSpec {
    /// Classes whose statements are stored in the recording as captured files (the full
    /// statement text: program, path, function body, library name).
    pub store: Vec<StatementClass>,
    /// Largest statement stored, in bytes (longer ones are cut and flagged).
    pub max_statement_bytes: usize,
    /// Most captured statements stored per session (later ones are still reported).
    pub max_per_session: usize,
    /// Answers by class, first match wins. Statements of no listed class go to the dialect.
    pub rules: Vec<CapturedRule>,
}

/// The answer to statements of some classes.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedRule {
    /// Identifier reported as the answer's source (`captured:<id>`).
    pub id: String,
    /// The rule applies when the statement has one of these classes.
    pub classes: Vec<StatementClass>,
    /// What is sent.
    pub answer: CapturedAnswer,
}

/// What a captured statement gets, tagged by `kind` (`{ kind: error, key: … }`).
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CapturedAnswer {
    /// The persona error with this key. Variables: `name` (the first literal target the
    /// classifier found: path, program, host), `query` (the statement, cut).
    Error {
        /// Key in the persona's `errors`.
        key: String,
    },
    /// A command tag and no rows (`COPY 0`, `CREATE FUNCTION`).
    Tag {
        /// Command tag.
        tag: String,
    },
    /// Whatever the dialect records for the statement; the persona's miss answer otherwise.
    Recorded,
}

/// Per-session limits enforced by the service (the persona bounds packets, messages,
/// uploads, input bytes and session time).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionLimits {
    /// Most statements answered per session (each simple-query statement, each `Parse` and
    /// each `Execute` counts).
    pub max_statements: u64,
    /// Persona error sent when the limit is passed; the session then ends.
    pub statements_exceeded_error: String,
}

/// A type an actor may declare in `CREATE TABLE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeSpec {
    /// Type OID in `RowDescription`.
    pub oid: u32,
    /// Type size (negative: variable).
    pub size: i16,
}

/// Fields of a notice, `{name}` replaced by the table name.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoticeSpec {
    /// `(code, value)` pairs in wire order (`S`, `V`, `C`, `M`…).
    pub fields: Vec<(String, String)>,
}

/// Command tags of the per-actor table statements (`{rows}`: the row count).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableTags {
    /// `CREATE TABLE`.
    pub create: String,
    /// `DROP TABLE`.
    pub drop: String,
    /// `INSERT … VALUES`.
    pub insert: String,
    /// `SELECT … FROM` one of the actor's tables.
    pub select: String,
}

/// Persona error keys of the per-actor table statements. Variable: `name` (the table).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableErrors {
    /// `CREATE TABLE` of a table that exists.
    pub exists: String,
    /// A type not in `types`.
    pub unknown_type: String,
    /// The state limits are reached.
    pub full: String,
}

/// The tables an actor creates, kept across the actor's sessions in the node's state store.
/// Only tables the actor created are answered from here: everything else goes to the dialect.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorStateSpec {
    /// How long an actor's tables are kept after its last change, in seconds.
    pub ttl_secs: u64,
    /// OID of the first table an actor creates (the next ones follow), reported in row
    /// descriptions.
    pub first_table_oid: u32,
    /// Most tables per actor.
    pub max_tables: usize,
    /// Most columns per table.
    pub max_columns: usize,
    /// Most rows kept per table (inserts beyond are answered and dropped).
    pub max_rows: usize,
    /// Largest encoded state per actor, in bytes.
    pub max_bytes: usize,
    /// Declarable types: name as written, lower case (`text`, `integer`, `character varying`).
    pub types: BTreeMap<String, TypeSpec>,
    /// Command tags.
    pub tags: TableTags,
    /// Error keys.
    pub errors: TableErrors,
    /// Notice for `CREATE TABLE IF NOT EXISTS` of an existing table.
    pub exists_notice: NoticeSpec,
    /// Notice for `DROP TABLE IF EXISTS` of a table the actor does not have.
    pub drop_missing_notice: NoticeSpec,
}

impl PgServiceDescriptor {
    /// Parses a descriptor document.
    pub fn from_yaml(text: &str) -> Result<Self, String> {
        super::sqlcommon::parse_yaml(text)
    }

    /// Every persona error key the descriptor refers to, with where.
    pub fn error_keys(&self) -> Vec<(String, &str)> {
        let mut out = vec![(
            "limits.statements_exceeded_error".to_owned(),
            self.limits.statements_exceeded_error.as_str(),
        )];
        for r in &self.captured.rules {
            if let CapturedAnswer::Error { key } = &r.answer {
                out.push((format!("captured.rules[{}].answer.error.key", r.id), key));
            }
        }
        if let Some(s) = &self.actor_state {
            out.push(("actor_state.errors.exists".into(), &s.errors.exists));
            out.push((
                "actor_state.errors.unknown_type".into(),
                &s.errors.unknown_type,
            ));
            out.push(("actor_state.errors.full".into(), &s.errors.full));
        }
        out
    }

    /// Internal consistency.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(GssEncryption::Reply { reply_hex }) = &self.gss_encryption {
            match hex::decode(reply_hex) {
                Ok(b) if !b.is_empty() && b.len() <= 4096 => {}
                _ => return Err("gss_encryption.reply_hex: 1 to 4096 bytes of hex".into()),
            }
        }
        if self.limits.max_statements == 0 {
            return Err("limits.max_statements must be positive".into());
        }
        if self.captured.max_statement_bytes == 0 {
            return Err("captured.max_statement_bytes must be positive".into());
        }
        let mut ids = std::collections::BTreeSet::new();
        for r in &self.captured.rules {
            if !ids.insert(r.id.as_str()) {
                return Err(format!("captured.rules: duplicate id {}", r.id));
            }
            if r.classes.is_empty() {
                return Err(format!("captured.rules[{}]: no class", r.id));
            }
        }
        if self.bridge.event_queue == 0 {
            return Err("bridge.event_queue must be positive".into());
        }
        if let Some(s) = &self.actor_state {
            if s.max_tables == 0 || s.max_columns == 0 || s.max_bytes == 0 {
                return Err(
                    "actor_state: max_tables, max_columns and max_bytes must be positive".into(),
                );
            }
            if s.max_bytes > crate::shared::state::MAX_VALUE_BYTES {
                return Err(format!(
                    "actor_state.max_bytes exceeds the state store's {} bytes",
                    crate::shared::state::MAX_VALUE_BYTES
                ));
            }
            if s.types.is_empty() {
                return Err("actor_state.types: at least one type".into());
            }
            for k in s.types.keys() {
                if k.is_empty() || k != &k.to_ascii_lowercase() || k.split(' ').count() > 2 {
                    return Err(format!(
                        "actor_state.types: `{k}` must be one or two lower-case words"
                    ));
                }
            }
            for (path, n) in [
                ("actor_state.exists_notice", &s.exists_notice),
                ("actor_state.drop_missing_notice", &s.drop_missing_notice),
            ] {
                if n.fields.is_empty() || n.fields.iter().any(|(c, _)| c.len() != 1) {
                    return Err(format!("{path}: fields with one-byte codes are required"));
                }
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
            .join("tests/fixtures/svc-postgres")
            .join(name);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    #[test]
    fn fixture_parses_and_validates() {
        let d = PgServiceDescriptor::from_yaml(&fixture("illustrative-postgres-service.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
        d.validate().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(d.persona, "illustrative-pg-decoy-a");
        assert!(d.actor_state.is_some());
        assert!(d.captured.store.contains(&StatementClass::CommandExecution));
        assert!(d.error_keys().len() >= 3);
    }

    #[test]
    fn unknown_fields_and_missing_sections_are_refused() {
        assert!(PgServiceDescriptor::from_yaml("persona: p\nbanner: x\n").is_err());
        // No default for the captured rules or the limits.
        assert!(PgServiceDescriptor::from_yaml("persona: p\ndialect: d\n").is_err());
    }

    #[test]
    fn bad_values_are_refused() {
        let mut d = PgServiceDescriptor::from_yaml(&fixture("illustrative-postgres-service.yaml"))
            .unwrap_or_else(|e| panic!("{e}"));
        d.gss_encryption = Some(GssEncryption::Reply {
            reply_hex: "zz".into(),
        });
        assert!(d.validate().is_err());
        d.gss_encryption = None;
        d.limits.max_statements = 0;
        assert!(d.validate().is_err());
    }
}
