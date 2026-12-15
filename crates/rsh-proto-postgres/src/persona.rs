//! The PostgreSQL persona: everything an attacker could fingerprint before and around queries.
//!
//! The engine contains no product text. Every byte it sends during startup, authentication,
//! errors, timeouts and limits comes from a [`PgPersona`], which deserialises from YAML or JSON
//! with unknown fields rejected. Query answers come from a separate descriptor (see
//! [`crate::responder`]).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::template::{Template, check_time_format};

/// Error raised by an inconsistent persona.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid PostgreSQL persona at `{path}`: {reason}")]
pub struct PersonaError {
    /// Dotted path of the offending field.
    pub path: String,
    /// What is wrong with it.
    pub reason: String,
}

pub(crate) fn perr(path: impl Into<String>, reason: impl Into<String>) -> PersonaError {
    PersonaError {
        path: path.into(),
        reason: reason.into(),
    }
}

/// Complete description of one PostgreSQL server build as served by one decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgPersona {
    /// Free facts available to templates as `{fact.<name>}` (version, platform…).
    #[serde(default)]
    pub facts: BTreeMap<String, String>,
    /// Protocol versions.
    pub protocol: ProtocolConfig,
    /// Startup packet handling and the messages after authentication.
    pub startup: StartupConfig,
    /// TLS and encryption requests.
    pub tls: TlsConfig,
    /// Authentication rules and methods.
    pub auth: AuthConfig,
    /// Run-time parameters (`SHOW`, `SET`, `ParameterStatus`), in no particular order.
    pub settings: Vec<Setting>,
    /// Databases that exist. Others get the `unknown_database` error after authentication.
    pub databases: Vec<String>,
    /// Size and count limits.
    pub limits: Limits,
    /// Idle and session timeouts.
    pub timeouts: Timeouts,
    /// Response pacing.
    #[serde(default)]
    pub pacing: Pacing,
    /// Clock used by `{now:…}`.
    #[serde(default)]
    pub clock: Clock,
    /// Error and notice messages by key (see [`REQUIRED_ERRORS`]).
    pub errors: BTreeMap<String, ErrorSpec>,
}

/// Protocol version handling.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolConfig {
    /// Oldest minor version of protocol 3 accepted.
    #[serde(default)]
    pub min_minor: u16,
    /// Newest minor version of protocol 3 supported.
    pub max_minor: u16,
    /// Answer a newer minor version or `_pq_.` options with `NegotiateProtocolVersion`
    /// (otherwise: the `unsupported_protocol` error).
    pub negotiate: bool,
    /// Type OID described for a `$n` parameter that neither the client nor the recorded
    /// exchange typed.
    pub default_param_type: u32,
}

/// What to do with a malformed or over-long packet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum LimitAction {
    /// Close without a word (the product logs the problem but tells the client nothing).
    Close,
    /// Send the error with this key, then close.
    Error {
        /// Key in `errors`.
        error: String,
    },
}

/// Startup packet and post-authentication messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartupConfig {
    /// Largest startup packet accepted, length word included.
    pub max_packet_bytes: u32,
    /// Smallest startup packet accepted, length word included.
    pub min_packet_bytes: u32,
    /// Startup packet outside those bounds.
    pub invalid_length: LimitAction,
    /// User and database names are cut to this many bytes.
    pub identifier_max_bytes: usize,
    /// Startup options that are not run-time parameters (`user`, `database`, `options`,
    /// `replication`).
    pub special_params: Vec<String>,
    /// Options neither special nor a known setting: error key, or `None` to ignore them.
    #[serde(default)]
    pub unknown_param_error: Option<String>,
    /// `ParameterStatus` messages after `AuthenticationOk`, in order. Values are templates
    /// (`{setting.<name>}` is the current value).
    pub parameter_status: Vec<StatusEntry>,
    /// `BackendKeyData`.
    pub backend_key: BackendKeyRule,
}

/// One `ParameterStatus` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusEntry {
    /// Parameter name as sent.
    pub name: String,
    /// Value.
    pub value: Template,
}

/// How the process id and cancel key are generated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendKeyRule {
    /// Smallest process id (used when the handler provides none).
    pub pid_min: u32,
    /// Largest process id.
    pub pid_max: u32,
    /// Secret key length in bytes (4 for protocol 3.0).
    pub secret_len: usize,
}

/// Answer to `SSLRequest`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsAnswer {
    /// `S`, then the handshake (requires an upgrader; without one the answer is `N`).
    Accept,
    /// `N`.
    Refuse,
}

/// What happens to bytes a client sent after `SSLRequest` before reading the answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum EarlyData {
    /// Send this error in clear and close (behaviour of fixed servers).
    Reject {
        /// Key in `errors`.
        error: String,
    },
    /// Drop the bytes and continue.
    Discard,
    /// Keep them as the start of the next phase (TLS handshake or startup).
    Carry,
}

/// TLS and encryption requests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Answer to `SSLRequest`.
    pub ssl_request: TlsAnswer,
    /// Accept a TLS ClientHello as the first bytes (direct TLS).
    #[serde(default)]
    pub direct: bool,
    /// ALPN protocol required on direct TLS (`None`: not checked).
    #[serde(default)]
    pub direct_alpn: Option<String>,
    /// Bytes pipelined after an encryption request.
    pub early_data: EarlyData,
    /// Key of the error sent for an encryption request on an already encrypted connection
    /// (`None`: treated as an unsupported protocol version).
    #[serde(default)]
    pub repeated_request_error: Option<String>,
}

/// Connection type condition of an authentication rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnType {
    /// Any connection.
    Any,
    /// TLS only.
    Tls,
    /// Clear text only.
    Plain,
}

/// Authentication method of a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Method {
    /// No password; the policy is not asked.
    Trust,
    /// Refuse with the rule's error.
    Reject,
    /// Clear-text password (`AuthenticationCleartextPassword`).
    Password,
    /// MD5 challenge-response.
    Md5,
    /// SCRAM-SHA-256 (and -PLUS over TLS when configured).
    #[serde(rename = "scram-sha-256")]
    ScramSha256,
}

/// One authentication rule. The first rule whose conditions hold selects the method.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthRule {
    /// Connection type.
    pub connection: ConnType,
    /// Databases (`None`: all).
    #[serde(default)]
    pub databases: Option<Vec<String>>,
    /// Users (`None`: all).
    #[serde(default)]
    pub users: Option<Vec<String>>,
    /// Method.
    pub method: Method,
    /// Error key for a rejected attempt (`reject` method, or a failed password).
    /// Default: `auth_failed` (or `rejected_by_rule` for `reject`).
    #[serde(default)]
    pub error: Option<String>,
}

/// Authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// Rules in order. No match: `no_hba_entry` (or `no_hba_entry_tls` on TLS).
    pub rules: Vec<AuthRule>,
    /// SCRAM parameters.
    pub scram: ScramConfig,
}

/// What to do with SCRAM channel binding the engine cannot verify (no expected value).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnverifiableBinding {
    /// Accept the client's binding data (it is still recorded).
    Accept,
    /// Fail with `scram_channel_binding_mismatch`.
    Reject,
}

/// SCRAM-SHA-256.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScramConfig {
    /// Iteration count announced.
    pub iterations: u32,
    /// Salt length in bytes.
    pub salt_len: usize,
    /// Per-decoy secret (hex, at least 16 bytes) from which each user's salt is derived, so
    /// that a user always gets the same salt and unknown users cannot be told apart.
    pub salt_seed: String,
    /// Raw server nonce length in bytes (sent base64-encoded).
    pub nonce_len: usize,
    /// Mechanisms offered on clear-text connections, in order.
    pub mechanisms_plain: Vec<String>,
    /// Mechanisms offered on TLS connections, in order.
    pub mechanisms_tls: Vec<String>,
    /// Expected `tls-server-end-point` channel-binding data (hex), when the certificate is
    /// known.
    #[serde(default)]
    pub tls_server_end_point: Option<String>,
    /// Binding that cannot be verified.
    pub unverifiable_binding: UnverifiableBinding,
}

/// A run-time parameter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    /// Canonical name, as `SHOW` reports it (lookup ignores case).
    pub name: String,
    /// Initial value (template; `{startup.<option>}` reflects the startup packet).
    pub value: Template,
    /// `SET` fails with `setting_read_only`.
    #[serde(default)]
    pub read_only: bool,
    /// A change is reported with `ParameterStatus`.
    #[serde(default)]
    pub report: bool,
}

/// Size and count limits. `*_max` fields that describe the product come from captures; the
/// `engine_*` fields bound the decoy's memory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Largest message of most types, length word included.
    pub small_message_max: u32,
    /// Largest message of the types in `large_types`.
    pub large_message_max: u32,
    /// Message types allowed up to `large_message_max` (for example `QPBFd`).
    pub large_types: String,
    /// Largest authentication message (`p`).
    pub auth_message_max: u32,
    /// Message over the product limit.
    pub oversized: LimitAction,
    /// Largest message the engine buffers; larger ones are treated as over the product limit.
    pub engine_message_max: u32,
    /// Most options in a startup packet.
    pub max_startup_params: usize,
    /// Most parameters or format codes in one message.
    pub max_fields: usize,
    /// Most statements in one simple query.
    pub max_statements: usize,
    /// Most tokens examined per statement.
    pub max_tokens: usize,
    /// Most named prepared statements.
    pub max_prepared: usize,
    /// Most named portals.
    pub max_portals: usize,
    /// Most bytes stored per upload (bytes beyond are hashed and dropped).
    pub max_upload_bytes: u64,
    /// Most bytes read from the client over the connection.
    pub max_input_bytes: u64,
    /// Most bytes of a statement or parameter kept in events.
    pub max_event_bytes: usize,
}

/// A timeout and what is sent when it fires.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeout {
    /// Milliseconds.
    pub ms: u64,
    /// Error key sent before closing (`None`: silent close).
    #[serde(default)]
    pub error: Option<String>,
}

/// Timeouts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    /// From connection to a complete startup packet, and through authentication.
    pub authentication: Timeout,
    /// Idle between queries outside a transaction (`None`: no limit).
    #[serde(default)]
    pub idle: Option<Timeout>,
    /// Idle inside a transaction block.
    #[serde(default)]
    pub idle_in_transaction: Option<Timeout>,
    /// Total connection time (engine safety bound).
    pub session_ms: u64,
}

/// Response pacing (delays before the answer is sent).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pacing {
    /// Before `AuthenticationOk`.
    #[serde(default)]
    pub auth_ok_ms: u64,
    /// Before an authentication failure.
    #[serde(default)]
    pub auth_failure_ms: u64,
    /// Before a query result: uniform in `[min, max]` milliseconds.
    #[serde(default)]
    pub query_ms: (u64, u64),
}

/// Wall-clock rendering for `{now:…}`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Clock {
    /// Offset from UTC in minutes.
    #[serde(default)]
    pub utc_offset_minutes: i32,
}

/// An `ErrorResponse` or `NoticeResponse`: fields in wire order, or raw bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorSpec {
    /// `(code, value)` pairs in order: `S` severity, `V` non-localised severity, `C` SQLSTATE,
    /// `M` message, `D` detail, `H` hint, `P` position, `F` file, `L` line, `R` routine…
    #[serde(default)]
    pub fields: Vec<(String, Template)>,
    /// Exact message bytes (hex, type byte included) instead of `fields`, for old protocol
    /// formats.
    #[serde(default)]
    pub raw_hex: Option<String>,
    /// The connection closes after this message when it is sent during a query.
    #[serde(default)]
    pub fatal: bool,
}

impl ErrorSpec {
    pub(crate) fn check(
        &self,
        path: &str,
        known: &dyn Fn(&str) -> bool,
    ) -> Result<(), PersonaError> {
        if self.fields.is_empty() == self.raw_hex.is_none() {
            return Err(perr(
                path,
                "exactly one of `fields` and `raw_hex` is required",
            ));
        }
        if let Some(h) = &self.raw_hex
            && (hex::decode(h).is_err() || h.is_empty())
        {
            return Err(perr(format!("{path}.raw_hex"), "not hex"));
        }
        for (i, (code, v)) in self.fields.iter().enumerate() {
            if code.len() != 1 || !code.is_ascii() || code == "\0" {
                return Err(perr(
                    format!("{path}.fields[{i}]"),
                    "code must be one ASCII byte",
                ));
            }
            v.check(known)
                .map_err(|e| perr(format!("{path}.fields[{i}]"), e.to_string()))?;
        }
        Ok(())
    }

    /// SQLSTATE of the error, if it has a `C` field.
    pub fn sqlstate(&self) -> Option<&str> {
        self.fields
            .iter()
            .find(|(c, _)| c == "C")
            .map(|(_, v)| v.as_str())
    }
}

/// Upper bound on SCRAM iterations: every login attempt for a honey account costs one PBKDF2
/// computation, so the persona cannot make that unbounded.
pub const MAX_SCRAM_ITERATIONS: u32 = 100_000;

/// Error keys every persona must define.
pub const REQUIRED_ERRORS: &[&str] = &[
    "unsupported_protocol",
    "no_user",
    "no_hba_entry",
    "auth_failed",
    "unknown_database",
    "too_many_connections",
    "protocol_violation",
    "in_failed_transaction",
    "prepared_exists",
    "prepared_missing",
    "portal_missing",
    "bind_param_count",
    "copy_fail",
    "scram_invalid_mechanism",
    "setting_unknown",
    "setting_read_only",
    "miss",
];

/// Placeholder names a persona template may use (prefixes end with `.`).
const PERSONA_PLACEHOLDERS: &[&str] = &[
    "user",
    "database",
    "host",
    "port",
    "name",
    "major",
    "minor",
    "type",
    "count",
    "expected",
    "statement",
    "portal",
    "reason",
    "value",
    "server_major",
    "server_minor",
    "tls",
    "now",
    "pid",
    "query",
];
const PERSONA_PREFIXES: &[&str] = &["fact.", "startup.", "setting."];

pub(crate) fn known_placeholder(n: &str) -> bool {
    PERSONA_PLACEHOLDERS.contains(&n) || PERSONA_PREFIXES.iter().any(|p| n.starts_with(p))
}

impl PgPersona {
    /// Checks internal consistency. [`crate::serve_connection`] calls it before serving.
    pub fn validate(&self) -> Result<(), PersonaError> {
        for k in REQUIRED_ERRORS {
            if !self.errors.contains_key(*k) {
                return Err(perr(format!("errors.{k}"), "required error is missing"));
            }
        }
        for (k, e) in &self.errors {
            e.check(&format!("errors.{k}"), &known_placeholder)?;
            for (_, v) in &e.fields {
                for p in v
                    .parts()
                    .map_err(|e| perr(format!("errors.{k}"), e.to_string()))?
                {
                    if let crate::template::Part::Var {
                        name: "now",
                        arg: Some(f),
                        ..
                    } = p
                    {
                        check_time_format(f).map_err(|r| perr(format!("errors.{k}"), r))?;
                    }
                }
            }
        }
        let need = |path: &str, key: &str| -> Result<(), PersonaError> {
            if self.errors.contains_key(key) {
                Ok(())
            } else {
                Err(perr(path, format!("error key `{key}` is not defined")))
            }
        };
        let action = |path: &str, a: &LimitAction| match a {
            LimitAction::Close => Ok(()),
            LimitAction::Error { error } => need(path, error),
        };
        if self.protocol.min_minor > self.protocol.max_minor {
            return Err(perr("protocol.min_minor", "greater than max_minor"));
        }
        let s = &self.startup;
        if s.min_packet_bytes < 8 || s.min_packet_bytes > s.max_packet_bytes {
            return Err(perr(
                "startup.min_packet_bytes",
                "must be at least 8 and at most max",
            ));
        }
        action("startup.invalid_length", &s.invalid_length)?;
        if s.identifier_max_bytes == 0 {
            return Err(perr("startup.identifier_max_bytes", "must be positive"));
        }
        if let Some(k) = &s.unknown_param_error {
            need("startup.unknown_param_error", k)?;
        }
        for (i, e) in s.parameter_status.iter().enumerate() {
            e.value
                .check(&known_placeholder)
                .map_err(|r| perr(format!("startup.parameter_status[{i}]"), r.to_string()))?;
        }
        let bk = &s.backend_key;
        if bk.pid_min > bk.pid_max || bk.secret_len == 0 || bk.secret_len > 256 {
            return Err(perr(
                "startup.backend_key",
                "pid range empty or secret length not in 1..=256",
            ));
        }
        match &self.tls.early_data {
            EarlyData::Reject { error } => need("tls.early_data.error", error)?,
            EarlyData::Discard | EarlyData::Carry => {}
        }
        if let Some(k) = &self.tls.repeated_request_error {
            need("tls.repeated_request_error", k)?;
        }
        if self.auth.rules.is_empty() {
            return Err(perr("auth.rules", "at least one rule is required"));
        }
        for (i, r) in self.auth.rules.iter().enumerate() {
            if let Some(k) = &r.error {
                need(&format!("auth.rules[{i}].error"), k)?;
            } else if r.method == Method::Reject {
                need(&format!("auth.rules[{i}].error"), "rejected_by_rule")?;
            }
        }
        let sc = &self.auth.scram;
        let seed =
            hex::decode(&sc.salt_seed).map_err(|_| perr("auth.scram.salt_seed", "not hex"))?;
        if seed.len() < 16 {
            return Err(perr(
                "auth.scram.salt_seed",
                "at least 16 bytes are required",
            ));
        }
        if sc.iterations == 0
            || sc.iterations > MAX_SCRAM_ITERATIONS
            || sc.salt_len == 0
            || sc.salt_len > 64
            || sc.nonce_len == 0
            || sc.nonce_len > 64
        {
            return Err(perr(
                "auth.scram",
                "iterations (1..=100000), salt_len and nonce_len (1..=64) must be in range",
            ));
        }
        for (path, list) in [
            ("auth.scram.mechanisms_plain", &sc.mechanisms_plain),
            ("auth.scram.mechanisms_tls", &sc.mechanisms_tls),
        ] {
            for m in list {
                if m != "SCRAM-SHA-256" && m != "SCRAM-SHA-256-PLUS" {
                    return Err(perr(path, format!("unsupported mechanism `{m}`")));
                }
            }
            if list.is_empty() {
                return Err(perr(path, "at least one mechanism is required"));
            }
        }
        if sc.mechanisms_plain.iter().any(|m| m.ends_with("-PLUS")) {
            return Err(perr("auth.scram.mechanisms_plain", "-PLUS needs TLS"));
        }
        if let Some(h) = &sc.tls_server_end_point
            && hex::decode(h).is_err()
        {
            return Err(perr("auth.scram.tls_server_end_point", "not hex"));
        }
        for (i, st) in self.settings.iter().enumerate() {
            st.value
                .check(&known_placeholder)
                .map_err(|r| perr(format!("settings[{i}]"), r.to_string()))?;
        }
        let l = &self.limits;
        if l.small_message_max < 5
            || l.large_message_max < l.small_message_max
            || l.engine_message_max < 5
            || l.auth_message_max < 5
        {
            return Err(perr("limits", "message limits are inconsistent"));
        }
        action("limits.oversized", &l.oversized)?;
        if l.max_fields == 0 || l.max_statements == 0 || l.max_tokens == 0 || l.max_event_bytes == 0
        {
            return Err(perr("limits", "counts must be positive"));
        }
        let t = &self.timeouts;
        for (path, to) in [
            ("timeouts.authentication", Some(&t.authentication)),
            ("timeouts.idle", t.idle.as_ref()),
            (
                "timeouts.idle_in_transaction",
                t.idle_in_transaction.as_ref(),
            ),
        ] {
            if let Some(to) = to {
                if to.ms == 0 {
                    return Err(perr(path, "must be positive"));
                }
                if let Some(k) = &to.error {
                    need(path, k)?;
                }
            }
        }
        if t.session_ms == 0 {
            return Err(perr("timeouts.session_ms", "must be positive"));
        }
        if self.pacing.query_ms.0 > self.pacing.query_ms.1 {
            return Err(perr("pacing.query_ms", "min greater than max"));
        }
        Ok(())
    }

    /// The setting named `name`, ignoring case.
    pub fn setting(&self, name: &str) -> Option<&Setting> {
        self.settings
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
    }

    /// The error with `key`.
    pub fn error(&self, key: &str) -> Option<&ErrorSpec> {
        self.errors.get(key)
    }
}
