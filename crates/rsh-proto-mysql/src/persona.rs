//! The persona: everything an attacker could fingerprint about a MySQL-family server, as data.
//!
//! Nothing here is a product profile. Fixtures under `tests/fixtures/illustrative-*` use
//! invented values.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::codec::caps;
use crate::template::{Part, Template, check_time_format};

/// Error raised by an inconsistent persona.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid MySQL persona at `{path}`: {reason}")]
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

/// A MySQL-family server persona.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MyPersona {
    /// Free values for templates (`{fact.version}`).
    #[serde(default)]
    pub facts: BTreeMap<String, String>,
    /// The initial handshake packet.
    pub greeting: Greeting,
    /// TLS behaviour.
    pub tls: TlsConfig,
    /// Authentication.
    pub auth: AuthConfig,
    /// Compressed protocol.
    #[serde(default)]
    pub compression: Compression,
    /// Session behaviour.
    pub session: SessionConfig,
    /// Limits.
    pub limits: Limits,
    /// Timeouts.
    pub timeouts: Timeouts,
    /// Response pacing.
    #[serde(default)]
    pub pacing: Pacing,
    /// Clock.
    #[serde(default)]
    pub clock: Clock,
    /// Every error the engine can send, by key.
    pub errors: BTreeMap<String, ErrorSpec>,
}

/// The initial handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Greeting {
    /// Byte layout of the greeting payload, in order.
    pub layout: Vec<Item>,
    /// Capability flags advertised, by name (see `codec::caps::NAMES`). `ssl` is withdrawn
    /// when no TLS upgrader is configured.
    pub capabilities: Vec<String>,
    /// Extended capabilities word (MariaDB-style greetings), for the `caps_ext` item.
    #[serde(default)]
    pub extended_capabilities: u32,
    /// Character set number.
    pub charset: u8,
    /// Status flags.
    pub status: u16,
    /// Scramble (nonce) generation.
    pub scramble: ScrambleRule,
    /// Connection id range when the handler does not assign one.
    pub connection_id: IdRange,
    /// When admission control is applied.
    #[serde(default)]
    pub admission: AdmissionPoint,
    /// ERR packets sent before the client's capabilities are known (admission refusal before
    /// the greeting, unreadable handshake responses) carry the `#` SQL-state marker.
    #[serde(default)]
    pub early_error_sql_state: bool,
}

/// When admission control is applied.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionPoint {
    /// The refusal replaces the greeting (sequence 0).
    #[default]
    BeforeGreeting,
    /// The refusal answers the handshake response.
    AfterResponse,
}

fn yes() -> bool {
    true
}

/// One element of the greeting layout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Item {
    /// A computed field.
    Field(Field),
    /// One byte.
    U8 {
        /// Value.
        u8: u8,
    },
    /// Two bytes, little-endian.
    U16 {
        /// Value.
        u16: u16,
    },
    /// Four bytes, little-endian.
    U32 {
        /// Value.
        u32: u32,
    },
    /// Literal bytes.
    Hex {
        /// Hex.
        hex: String,
    },
    /// `n` zero bytes.
    Zeros {
        /// Count.
        zeros: usize,
    },
    /// Templated text followed by NUL.
    Cstr {
        /// Text.
        cstr: Template,
    },
    /// Templated text without terminator.
    Str {
        /// Text.
        str: Template,
    },
    /// Part of the scramble: `[from, to)`.
    Scramble {
        /// Byte range.
        scramble: [usize; 2],
    },
}

/// Computed greeting fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    /// Connection id, 4 bytes.
    ConnId,
    /// Lower 16 bits of the capabilities.
    CapsLow,
    /// Upper 16 bits of the capabilities.
    CapsHigh,
    /// Extended capabilities, 4 bytes.
    CapsExt,
    /// Character set, 1 byte.
    Charset,
    /// Status flags, 2 bytes.
    Status,
    /// Scramble length + 1, 1 byte.
    ScrambleLenPlusOne,
    /// Default plugin name followed by NUL.
    DefaultPlugin,
}

/// How the scramble is generated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScrambleRule {
    /// Length in bytes.
    pub len: usize,
    /// Lowest byte value.
    pub min: u8,
    /// Highest byte value.
    pub max: u8,
    /// Byte values never used.
    #[serde(default)]
    pub exclude: Vec<u8>,
}

/// An inclusive id range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdRange {
    /// Lowest.
    pub min: u32,
    /// Highest.
    pub max: u32,
}

/// TLS behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Bytes received after the SSL request that do not start a TLS handshake record (a
    /// ClientHello following the request at once is normal and always handed to TLS).
    pub early_data: EarlyData,
}

/// What to do with non-TLS bytes after an SSL request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum EarlyData {
    /// Close (optionally after an error in clear text).
    Reject {
        /// Error key.
        #[serde(default)]
        error: Option<String>,
    },
    /// Drop the bytes.
    Discard,
    /// Hand the bytes to the TLS layer.
    Carry,
}

/// Connection type a rule applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnType {
    /// Both.
    Any,
    /// TLS only.
    Tls,
    /// Clear text only.
    Plain,
}

/// Server-side authentication plugins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Plugin {
    /// SHA-1 scramble.
    #[serde(rename = "mysql_native_password")]
    Native,
    /// SHA-256 scramble with fast/full authentication.
    #[serde(rename = "caching_sha2_password")]
    CachingSha2,
    /// SHA-256 password over TLS or RSA.
    #[serde(rename = "sha256_password")]
    Sha256,
    /// Clear-text password.
    #[serde(rename = "mysql_clear_password")]
    Clear,
    /// Refuse.
    #[serde(rename = "reject")]
    Reject,
}

impl Plugin {
    /// Wire name.
    pub fn name(self) -> &'static str {
        match self {
            Plugin::Native => "mysql_native_password",
            Plugin::CachingSha2 => "caching_sha2_password",
            Plugin::Sha256 => "sha256_password",
            Plugin::Clear => "mysql_clear_password",
            Plugin::Reject => "reject",
        }
    }
}

/// One authentication rule; the first matching rule wins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthRule {
    /// Connection type.
    #[serde(default = "any")]
    pub connection: ConnType,
    /// Users (`None`: all).
    #[serde(default)]
    pub users: Option<Vec<String>>,
    /// Plugin.
    pub plugin: Plugin,
    /// Error key on failure (default `access_denied`).
    #[serde(default)]
    pub error: Option<String>,
}

fn any() -> ConnType {
    ConnType::Any
}

/// Scramble used in an authentication switch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchScramble {
    /// The greeting's scramble.
    #[default]
    Same,
    /// A fresh scramble.
    New,
}

/// `caching_sha2_password` fast-path behaviour.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FastAuth {
    /// Always ask for full authentication (the password itself, over TLS or RSA).
    #[default]
    Never,
    /// Fast success when the scramble verifies against a known honey password.
    WhenVerified,
}

/// The decoy's RSA key pair for password exchange without TLS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPair {
    /// Private key, PKCS#8 or PKCS#1 PEM.
    pub private_key_pem: String,
    /// Public key exactly as sent to clients.
    pub public_key_pem: String,
}

/// Authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// Plugin named in the greeting.
    pub default_plugin: Plugin,
    /// Rules.
    pub rules: Vec<AuthRule>,
    /// Scramble used in an authentication switch.
    #[serde(default)]
    pub switch_scramble: SwitchScramble,
    /// `caching_sha2_password` fast path.
    #[serde(default)]
    pub fast_auth: FastAuth,
    /// RSA key pair (`None`: public key requests get `public_key_unavailable`).
    #[serde(default)]
    pub key_pair: Option<KeyPair>,
}

/// Compressed protocol (zlib).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compression {
    /// zlib supported (the `compress` capability must then be advertised).
    #[serde(default)]
    pub zlib: bool,
    /// Payloads shorter than this are sent uncompressed.
    #[serde(default = "fifty")]
    pub min_length: usize,
    /// zlib level (0–9).
    #[serde(default = "six")]
    pub level: u32,
}

impl Default for Compression {
    fn default() -> Self {
        Self {
            zlib: false,
            min_length: 50,
            level: 6,
        }
    }
}

fn six() -> u32 {
    6
}

fn fifty() -> usize {
    50
}

/// A system variable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Variable {
    /// Name.
    pub name: String,
    /// Initial value (templated).
    pub value: Template,
    /// `SET` is refused.
    #[serde(default)]
    pub read_only: bool,
    /// Reported through session tracking when it changes.
    #[serde(default)]
    pub track: bool,
}

/// Session tracking.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackConfig {
    /// Report the current schema.
    #[serde(default)]
    pub schema: bool,
    /// Report state changes.
    #[serde(default)]
    pub state_change: bool,
    /// Report variables marked `track`.
    #[serde(default)]
    pub system_variables: bool,
}

/// Reply to `COM_SET_OPTION`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetOptionReply {
    /// EOF packet.
    #[default]
    Eof,
    /// OK packet.
    Ok,
}

/// Session behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionConfig {
    /// Databases that exist.
    pub databases: Vec<String>,
    /// System variables.
    pub variables: Vec<Variable>,
    /// Autocommit at login.
    #[serde(default = "yes")]
    pub autocommit: bool,
    /// Session tracking.
    #[serde(default)]
    pub track: TrackConfig,
    /// Reply to `COM_SET_OPTION`.
    #[serde(default)]
    pub set_option_reply: SetOptionReply,
    /// Text of `COM_STATISTICS`.
    pub statistics: Template,
    /// Definition sent for each placeholder of a prepared statement.
    pub param_column: ColumnTemplate,
    /// What a prepare that the responder does not answer gets.
    #[serde(default)]
    pub prepare_miss: PrepareMiss,
}

/// A column definition template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColumnTemplate {
    /// Catalog.
    pub catalog: String,
    /// Schema.
    #[serde(default)]
    pub schema: String,
    /// Table alias.
    #[serde(default)]
    pub table: String,
    /// Physical table.
    #[serde(default)]
    pub org_table: String,
    /// Column alias.
    #[serde(default)]
    pub name: String,
    /// Physical column.
    #[serde(default)]
    pub org_name: String,
    /// Character set number.
    pub charset: u16,
    /// Maximum length.
    pub length: u32,
    /// Type name (see `codec::types::NAMES`).
    #[serde(rename = "type")]
    pub type_name: String,
    /// Flags.
    #[serde(default)]
    pub flags: u16,
    /// Decimals.
    #[serde(default)]
    pub decimals: u8,
}

impl ColumnTemplate {
    /// The column definition.
    pub fn to_def(&self) -> crate::codec::ColumnDef {
        crate::codec::ColumnDef {
            catalog: self.catalog.clone(),
            schema: self.schema.clone(),
            table: self.table.clone(),
            org_table: self.org_table.clone(),
            name: self.name.clone(),
            org_name: self.org_name.clone(),
            charset: self.charset,
            length: self.length,
            type_code: crate::codec::types::by_name(&self.type_name).unwrap_or(0),
            flags: self.flags,
            decimals: self.decimals,
        }
    }
}

/// What a prepare without an answer gets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrepareMiss {
    /// The persona's `miss` error (and a `miss` event).
    #[default]
    Error,
    /// A prepare OK without result columns; the miss is reported at execution, with the
    /// bound parameters.
    Accept,
}

/// What to do when a limit is exceeded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum LimitAction {
    /// Close.
    Close,
    /// Send the error, then close.
    Error {
        /// Error key.
        error: String,
    },
}

/// Limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Largest accepted payload (all packets of one message).
    pub max_payload: usize,
    /// Behaviour above it.
    pub oversized: LimitAction,
    /// Connection attributes kept.
    pub max_attrs: usize,
    /// Statements examined per query.
    pub max_statements: usize,
    /// Tokens per statement.
    pub max_tokens: usize,
    /// Prepared statements per connection.
    pub max_prepared: usize,
    /// Parameters per statement or query.
    pub max_params: usize,
    /// Bytes stored per upload.
    pub max_upload_bytes: u64,
    /// Total input bytes per connection.
    pub max_input_bytes: u64,
    /// Bytes of raw text kept in an event.
    pub max_event_bytes: usize,
    /// Authentication round trips.
    pub max_auth_rounds: usize,
}

/// A timeout with an optional error sent on expiry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeout {
    /// Milliseconds.
    pub ms: u64,
    /// Error key.
    #[serde(default)]
    pub error: Option<String>,
}

/// Timeouts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    /// Until authentication completes.
    pub connect: Timeout,
    /// Idle between commands.
    pub wait: Timeout,
    /// Idle for clients that set the interactive flag.
    #[serde(default)]
    pub interactive: Option<Timeout>,
    /// Whole session.
    pub session_ms: u64,
}

/// Response pacing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pacing {
    /// Before the final OK of a login.
    #[serde(default)]
    pub auth_ok_ms: u64,
    /// Before an authentication error.
    #[serde(default)]
    pub auth_failure_ms: u64,
    /// Per statement, inclusive range.
    #[serde(default)]
    pub query_ms: (u64, u64),
}

/// Clock.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Clock {
    /// UTC offset for `{now:…}`.
    #[serde(default)]
    pub utc_offset_minutes: i32,
}

/// One error.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorSpec {
    /// Error number.
    #[serde(default)]
    pub code: u16,
    /// SQL state (sent with the 4.1 protocol).
    #[serde(default)]
    pub state: String,
    /// Message.
    #[serde(default)]
    pub message: Template,
    /// Or: the whole ERR payload (must start with 0xFF).
    #[serde(default)]
    pub raw_hex: Option<String>,
    /// Close the connection after sending.
    #[serde(default)]
    pub fatal: bool,
}

/// Error keys every persona must define.
pub const REQUIRED_ERRORS: &[&str] = &[
    "access_denied",
    "unknown_database",
    "too_many_connections",
    "handshake_error",
    "unknown_command",
    "miss",
    "packet_too_large",
    "local_infile_refused",
    "unknown_statement",
    "statement_param_count",
    "unknown_variable",
    "read_only_variable",
    "cursor_unsupported",
    "unsupported_command",
    "empty_query",
    "too_many_prepared",
];

const PLACEHOLDERS: &[&str] = &[
    "user",
    "host",
    "database",
    "using_password",
    "name",
    "command",
    "statement",
    "count",
    "expected",
    "max",
    "plugin",
    "value",
    "query",
    "now",
    "now_unix",
    "conn_id",
];
const PREFIXES: &[&str] = &["fact.", "var.", "attr."];

pub(crate) fn known_placeholder(n: &str) -> bool {
    PLACEHOLDERS.contains(&n) || PREFIXES.iter().any(|p| n.starts_with(p))
}

fn check_template(t: &Template, path: &str) -> Result<(), PersonaError> {
    t.check(&known_placeholder)
        .map_err(|e| perr(path, e.to_string()))?;
    for p in t.parts().map_err(|e| perr(path, e.to_string()))? {
        if let Part::Var {
            name: "now",
            arg: Some(f),
            ..
        } = p
        {
            check_time_format(f).map_err(|r| perr(path, r))?;
        }
    }
    Ok(())
}

impl MyPersona {
    /// Checks internal consistency. [`crate::serve_connection`] calls it before serving.
    pub fn validate(&self) -> Result<(), PersonaError> {
        for k in REQUIRED_ERRORS {
            if !self.errors.contains_key(*k) {
                return Err(perr(format!("errors.{k}"), "required error is missing"));
            }
        }
        for (k, e) in &self.errors {
            let path = format!("errors.{k}");
            match &e.raw_hex {
                Some(h) => {
                    let b = hex::decode(h).map_err(|_| perr(&path, "raw_hex is not hex"))?;
                    // Only ERR packets: never OK, EOF or a LOCAL INFILE request (0xFB).
                    if b.first() != Some(&0xff) {
                        return Err(perr(&path, "raw_hex must start with 0xFF (an ERR packet)"));
                    }
                }
                None => {
                    if e.code == 0 || e.state.len() != 5 || !e.state.is_ascii() {
                        return Err(perr(
                            &path,
                            "code must be non-zero and state 5 ASCII characters",
                        ));
                    }
                    check_template(&e.message, &path)?;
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
        // Greeting.
        let g = &self.greeting;
        let mut advertised = 0u32;
        for name in &g.capabilities {
            advertised |= caps::by_name(name)
                .ok_or_else(|| perr("greeting.capabilities", format!("unknown flag `{name}`")))?;
        }
        for (flag, why) in [
            (
                caps::OPTIONAL_RESULTSET_METADATA,
                "optional result-set metadata is not implemented",
            ),
            (
                caps::ZSTD_COMPRESSION_ALGORITHM,
                "zstd compression is not implemented",
            ),
            (
                caps::MULTI_FACTOR_AUTHENTICATION,
                "multi-factor authentication is not implemented",
            ),
        ] {
            if advertised & flag != 0 {
                return Err(perr("greeting.capabilities", why));
            }
        }
        if advertised & caps::COMPRESS != 0 && !self.compression.zlib {
            return Err(perr(
                "greeting.capabilities",
                "`compress` needs compression.zlib",
            ));
        }
        if advertised & caps::PROTOCOL_41 == 0 {
            return Err(perr("greeting.capabilities", "`protocol_41` is required"));
        }
        let s = &g.scramble;
        if s.len < 8 || s.len > 64 || s.min > s.max || s.min == 0 {
            return Err(perr("greeting.scramble", "len in 8..=64, 0 < min <= max"));
        }
        if (s.min..=s.max).all(|b| s.exclude.contains(&b)) {
            return Err(perr("greeting.scramble", "every byte value is excluded"));
        }
        if g.connection_id.min > g.connection_id.max {
            return Err(perr("greeting.connection_id", "min > max"));
        }
        for (i, it) in g.layout.iter().enumerate() {
            let path = format!("greeting.layout[{i}]");
            match it {
                Item::Hex { hex: h } => {
                    hex::decode(h).map_err(|_| perr(&path, "not hex"))?;
                }
                Item::Cstr { cstr: t } | Item::Str { str: t } => check_template(t, &path)?,
                Item::Scramble { scramble: [a, b] } => {
                    if a > b || *b > s.len {
                        return Err(perr(&path, "range outside the scramble"));
                    }
                }
                Item::Zeros { zeros } if *zeros > 1024 => {
                    return Err(perr(&path, "too many zero bytes"));
                }
                _ => {}
            }
        }
        // TLS.
        if let EarlyData::Reject { error: Some(k) } = &self.tls.early_data {
            need("tls.early_data.error", k)?;
        }
        // Auth.
        if self.auth.rules.is_empty() {
            return Err(perr("auth.rules", "at least one rule is required"));
        }
        if self.auth.default_plugin == Plugin::Reject {
            return Err(perr("auth.default_plugin", "must be a real plugin"));
        }
        for (i, r) in self.auth.rules.iter().enumerate() {
            if let Some(k) = &r.error {
                need(&format!("auth.rules[{i}].error"), k)?;
            }
        }
        if let Some(kp) = &self.auth.key_pair {
            crate::auth::load_key_pair(kp).map_err(|r| perr("auth.key_pair", r))?;
        }
        if self.compression.min_length == 0 || self.compression.level > 9 {
            return Err(perr(
                "compression",
                "min_length must be positive and level in 0..=9",
            ));
        }
        // Session.
        for (i, v) in self.session.variables.iter().enumerate() {
            check_template(&v.value, &format!("session.variables[{i}]"))?;
        }
        check_template(&self.session.statistics, "session.statistics")?;
        if crate::codec::types::by_name(&self.session.param_column.type_name).is_none() {
            return Err(perr("session.param_column.type", "unknown type name"));
        }
        // Limits.
        let l = &self.limits;
        if l.max_payload < 1024 || l.max_payload > 1 << 30 {
            return Err(perr("limits.max_payload", "must be in 1024..=2^30"));
        }
        if let LimitAction::Error { error } = &l.oversized {
            need("limits.oversized", error)?;
        }
        if l.max_statements == 0
            || l.max_tokens == 0
            || l.max_event_bytes == 0
            || l.max_auth_rounds == 0
        {
            return Err(perr(
                "limits",
                "statement, token, event and auth limits must be positive",
            ));
        }
        // Timeouts.
        for (path, t) in [
            ("timeouts.connect", Some(&self.timeouts.connect)),
            ("timeouts.wait", Some(&self.timeouts.wait)),
            ("timeouts.interactive", self.timeouts.interactive.as_ref()),
        ] {
            if let Some(t) = t {
                if t.ms == 0 {
                    return Err(perr(path, "must be positive"));
                }
                if let Some(k) = &t.error {
                    need(path, k)?;
                }
            }
        }
        if self.timeouts.session_ms == 0 {
            return Err(perr("timeouts.session_ms", "must be positive"));
        }
        if self.pacing.query_ms.0 > self.pacing.query_ms.1 {
            return Err(perr("pacing.query_ms", "min > max"));
        }
        Ok(())
    }

    /// Capability bits advertised.
    pub fn capabilities(&self) -> u32 {
        self.greeting
            .capabilities
            .iter()
            .filter_map(|n| caps::by_name(n))
            .fold(0, |a, b| a | b)
    }

    /// Variable by name, case-insensitive.
    pub fn variable(&self, name: &str) -> Option<&Variable> {
        self.session
            .variables
            .iter()
            .find(|v| v.name.eq_ignore_ascii_case(name))
    }
}
