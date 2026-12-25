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
    /// Protocol-level reactions (sequence errors, old clients, command refusals).
    #[serde(default)]
    pub protocol: Protocol,
    /// Character sets and collations: what the client's collation (handshake,
    /// `COM_CHANGE_USER`) and `character_set_results` change. Empty: neither changes
    /// anything (the original behaviour).
    #[serde(default)]
    pub charsets: Charsets,
    /// MariaDB protocol extensions the engine acts upon. Empty (the default): the extended
    /// capabilities are a greeting field only, as before.
    #[serde(default)]
    pub mariadb: MariaDb,
}

/// MariaDB protocol extensions. An extended capability (`greeting.extended_capabilities`)
/// is negotiated only when the greeting advertises it, the client asks for it, the greeting
/// clears `long_password` (the extended word is present) and the matching section below is
/// configured; otherwise it stays advertised only.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MariaDb {
    /// `COM_STMT_BULK_EXECUTE` (`stmt_bulk_operations`).
    #[serde(default)]
    pub bulk: Option<BulkConfig>,
    /// Column definitions carry the extended-metadata string (`extended_metadata`), filled
    /// from the responder's `extended_type` / `extended_format`.
    #[serde(default)]
    pub extended_metadata: bool,
    /// Result-set metadata caching (`cache_metadata`).
    #[serde(default)]
    pub cache_metadata: Option<CacheMetadata>,
    /// Statement id `0xFFFFFFFF` in `COM_STMT_EXECUTE` and `COM_STMT_BULK_EXECUTE` names the
    /// last statement prepared, unless a prepare failed since (pipelining).
    #[serde(default)]
    pub last_statement_id: bool,
    /// Statement ids are numbered across the server's connections
    /// (`MyHandler::statement_id`), and a failed prepare consumes one. Not tied to an
    /// extended capability.
    #[serde(default)]
    pub server_statement_ids: bool,
}

/// `COM_STMT_BULK_EXECUTE`: each row is answered by the responder as one execution of the
/// prepared statement; the rows' answers are combined into one reply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulkConfig {
    /// Rows read per command; more is answered with `error`.
    pub max_rows: usize,
    /// Error key for a body that does not parse, too many rows, or no bound types.
    pub error: String,
    /// Error key when a row's answer is a result set (bulk commands return none).
    pub result_set_error: String,
    /// Which row's insert id the combined OK carries (affected rows are summed).
    #[serde(default)]
    pub insert_id: BulkInsertId,
    /// The result set sent for `SEND_UNIT_RESULTS`: its columns, in order, each carrying one
    /// per-row value. `None`: the flag is ignored and the combined OK is sent.
    #[serde(default)]
    pub unit_results: Option<Vec<UnitColumn>>,
    /// Error key for the command from a client that did not negotiate
    /// `stmt_bulk_operations`. Absent: it is an unknown command.
    #[serde(default)]
    pub not_negotiated_error: Option<String>,
    /// The message of the combined OK: the first entry for the statement's first word
    /// whose `min_rows` the command reaches. None matching: the last row's message.
    #[serde(default)]
    pub info: Vec<BulkInfo>,
}

/// The message of a combined bulk OK for one kind of statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulkInfo {
    /// The statement's first word, without regard to case.
    pub statement: String,
    /// Fewest rows in the command for the message to be sent; below it there is none.
    #[serde(default)]
    pub min_rows: usize,
    /// The message: `{rows}`, `{affected}` (summed), `{warnings}`.
    pub message: Template,
}

/// Which insert id a combined bulk OK carries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BulkInsertId {
    /// The first non-zero one.
    #[default]
    First,
    /// The last non-zero one.
    Last,
}

/// One column of the per-row bulk result set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitColumn {
    /// Its definition.
    pub column: ColumnTemplate,
    /// What it carries.
    pub value: UnitValue,
}

/// A per-row bulk value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitValue {
    /// The row's affected rows.
    AffectedRows,
    /// The row's insert id.
    InsertId,
}

/// Result-set metadata caching: the column-count packet carries a `metadata follows` byte.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheMetadata {
    /// A binary result whose columns equal those the client last received for the
    /// statement (prepare or execution) leaves them out (byte 0); else byte 1.
    #[serde(default)]
    pub skip_unchanged: bool,
    /// After left-out definitions the EOF that would end them is still sent (without
    /// `deprecate_eof`).
    #[serde(default)]
    pub eof_without_metadata: bool,
}

/// Character sets and collations the server knows, and what they change in a session.
///
/// With a client collation from this table the session's character-set variables take its
/// character set and collation, and string columns of result metadata are sent in the
/// character set of `results_variable`: the column's character-set number becomes the
/// results collation and its length is recomputed for that character set's bytes per
/// character. Columns are written in the persona as the server sends them with the default
/// `results_variable` value.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Charsets {
    /// Every collation (`information_schema.COLLATIONS`).
    #[serde(default)]
    pub collations: Vec<CollationEntry>,
    /// Every character set (`information_schema.CHARACTER_SETS`), by name.
    #[serde(default)]
    pub sets: BTreeMap<String, CharsetEntry>,
    /// Character sets a client may not name, with the error key that answers (and ends the
    /// connection) instead of authentication; the message may use `{value}` (the name).
    #[serde(default)]
    pub refused_client: BTreeMap<String, String>,
    /// Variables a client collation sets to its character set name.
    #[serde(default)]
    pub client_charset_variables: Vec<String>,
    /// Variables a client collation sets to its collation name.
    #[serde(default)]
    pub client_collation_variables: Vec<String>,
    /// Variable naming the character set of results; `None`: metadata is never converted.
    #[serde(default)]
    pub results_variable: Option<String>,
    /// Pairs where setting the character-set variable also sets the collation variable to
    /// that character set's default collation (not reported by the session tracker).
    #[serde(default)]
    pub linked: Vec<LinkedVariables>,
}

/// One collation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollationEntry {
    /// Collation number (the handshake byte, `COM_CHANGE_USER`'s two bytes).
    pub id: u16,
    /// Character set name.
    pub charset: String,
    /// Collation name.
    pub name: String,
}

/// One character set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CharsetEntry {
    /// Default collation name.
    pub default_collation: String,
    /// Bytes per character at most (`MAXLEN`).
    pub maxlen: u32,
}

/// A character-set variable and the collation variable it drives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkedVariables {
    /// Character-set variable.
    pub charset: String,
    /// Collation variable.
    pub collation: String,
}

impl Charsets {
    /// The collation numbered `id`.
    pub fn collation(&self, id: u16) -> Option<&CollationEntry> {
        self.collations.iter().find(|c| c.id == id)
    }

    /// Number and bytes per character of the default collation of the character set
    /// `name` (case-insensitive).
    pub fn default_of(&self, name: &str) -> Option<(u16, u32)> {
        let (_, set) = self
            .sets
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name.trim()))?;
        let c = self
            .collations
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(&set.default_collation))?;
        Some((c.id, set.maxlen))
    }

    /// Bytes per character of the character set of collation `id`.
    pub fn maxlen_of(&self, id: u16) -> Option<u32> {
        let c = self.collation(id)?;
        self.sets.get(&c.charset).map(|s| s.maxlen)
    }
}

/// Protocol-level reactions. The defaults keep the engine's original behaviour.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Protocol {
    /// Sequence number of the `packets_out_of_order` error.
    #[serde(default)]
    pub out_of_order_seq: OutOfOrderSeq,
    /// A pre-4.1 handshake response (no `protocol_41`) gets `handshake_error`.
    #[serde(default)]
    pub require_protocol_41: bool,
    /// Command byte → error key, answered instead of the command (for commands the server
    /// refuses or does not know).
    #[serde(default)]
    pub command_errors: BTreeMap<u8, String>,
    /// Error key for an empty command packet (not even a command byte). Unset: the reply
    /// to an unparsable command (`malformed_packet`, else `unknown_command`).
    #[serde(default)]
    pub empty_packet_error: Option<String>,
    /// Command byte → error key when the command byte comes alone, without a body (for
    /// example `COM_FIELD_LIST` without a table name). Checked before the command is run,
    /// so the diagnostics area of the previous statement is kept.
    #[serde(default)]
    pub empty_body_errors: BTreeMap<u8, String>,
    /// The database name of `COM_INIT_DB` ends at its first NUL byte (C-string reading).
    #[serde(default)]
    pub init_db_until_nul: bool,
    /// Which capability flags govern the handshake response read after the TLS upgrade.
    #[serde(default)]
    pub tls_response_caps: TlsResponseCaps,
    /// Replies to replication commands not in `command_errors` (absent: unknown command).
    #[serde(default)]
    pub replication: Option<ReplicationReplies>,
}

/// Replies to replication commands (they are captured whatever the reply).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationReplies {
    /// `COM_REGISTER_SLAVE`.
    #[serde(default)]
    pub register: CommandReply,
    /// `COM_BINLOG_DUMP` and `COM_BINLOG_DUMP_GTID`.
    #[serde(default)]
    pub dump: CommandReply,
}

/// Reply to a command.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandReply {
    /// As an unknown command.
    #[default]
    Unknown,
    /// An OK packet.
    Ok,
    /// An EOF packet (for a dump: the end of the stream).
    Eof,
    /// The error with this key.
    Error(String),
}

/// Capability flags used to read the handshake response that follows an SSL request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsResponseCaps {
    /// The flags of the response itself.
    #[default]
    Response,
    /// The flags of the SSL request: the response's own flags are ignored (a database
    /// name sent without `connect_with_db` in the SSL request is read as the plugin).
    SslRequest,
}

/// Sequence number used for the `packets_out_of_order` error.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutOfOrderSeq {
    /// The client's sequence number plus one.
    #[default]
    AfterReceived,
    /// The number the server expected.
    Expected,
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
    /// Capability names advertised in the greeting but never negotiated: the session behaves
    /// as if the client had not asked for them.
    #[serde(default)]
    pub advertised_only: Vec<String>,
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
    /// MariaDB `ed25519` (client plugin `client_ed25519`): the server always switches to it
    /// with a fresh 32-byte nonce and the client answers with the 64-byte Ed25519 signature
    /// of the nonce, made with a key derived from SHA-512 of the password (MariaDB
    /// `plugin/auth_ed25519`).
    #[serde(rename = "client_ed25519", alias = "ed25519")]
    Ed25519,
    /// MariaDB `parsec`: the server switches to it with a 32-byte nonce, the client asks for
    /// the account's salt with an empty packet and answers with its own nonce and an Ed25519
    /// signature of both, the key being derived with PBKDF2-HMAC-SHA512 (needs
    /// `auth.parsec`; captured-mariadb-11.8).
    #[serde(rename = "parsec")]
    Parsec,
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
            Plugin::Ed25519 => "client_ed25519",
            Plugin::Parsec => "parsec",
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
    /// Accounts the rule applies to: those with a known password (the auth policy's honey
    /// accounts), the others, or both.
    #[serde(default)]
    pub account: AccountMatch,
    /// Scramble of an authentication switch under this rule (default `auth.switch_scramble`).
    #[serde(default)]
    pub switch_scramble: Option<SwitchScramble>,
}

/// Which accounts an authentication rule applies to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountMatch {
    /// Any account.
    #[default]
    Any,
    /// Accounts whose password the auth policy knows.
    Known,
    /// Accounts whose password the auth policy does not know.
    Unknown,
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
    /// Fast success when the scramble verifies and the handler's authentication cache holds
    /// the account (filled by a successful full authentication, emptied by the
    /// `flush_auth_cache` effect).
    Cached,
}

/// A `caching_sha2_password` scramble response that is not 32 bytes long.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MalformedScramble {
    /// Ask for full authentication anyway.
    #[default]
    FullAuth,
    /// Refuse at once (`using_password: YES`).
    Fail,
}

/// Authentication of `COM_CHANGE_USER`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeUserAuth {
    /// Like a login: an authentication switch only when the client's plugin differs.
    #[default]
    IfNeeded,
    /// Always an authentication switch, with a fresh scramble.
    AlwaysSwitchNew,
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
    /// Error key when a switch is needed but the client lacks `plugin_auth` (default: the
    /// rule's error).
    #[serde(default)]
    pub no_plugin_auth_error: Option<String>,
    /// A `caching_sha2_password` response of the wrong length.
    #[serde(default)]
    pub malformed_scramble: MalformedScramble,
    /// Authentication of `COM_CHANGE_USER`.
    #[serde(default)]
    pub change_user: ChangeUserAuth,
    /// Further authentication factors asked for after the first one succeeds, in order
    /// (multi-factor authentication; needs `multi_factor_authentication` negotiated). The
    /// factors whose `users` match a login apply to it; at most two.
    #[serde(default)]
    pub factors: Vec<AuthFactor>,
    /// The `parsec` plugin's account parameters (needed by a rule that selects it).
    #[serde(default)]
    pub parsec: Option<ParsecConfig>,
}

/// What a server keeps per `parsec` account.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParsecConfig {
    /// PBKDF2 runs `1024 << iteration_factor` rounds; at most 6.
    #[serde(default)]
    pub iteration_factor: u8,
    /// Hex; each account's salt is derived from it and the user name, so it stays the same
    /// from one connection to the next.
    pub salt_seed_hex: String,
}

/// One further authentication factor (`AuthNextFactor` packet: 0x02, plugin, data).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthFactor {
    /// Users it applies to (absent: every user).
    #[serde(default)]
    pub users: Option<Vec<String>>,
    /// Plugin name sent to the client.
    pub plugin: String,
    /// Plugin data sent with it, hex.
    #[serde(default)]
    pub data_hex: String,
    /// What the client's answer is.
    #[serde(default)]
    pub answer: FactorAnswer,
    /// Error key when the factor is refused (by the authentication policy for a password).
    #[serde(default = "access_denied")]
    pub error: String,
}

fn access_denied() -> String {
    "access_denied".into()
}

/// The client's answer to a further factor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactorAnswer {
    /// A clear-text password (NUL-terminated): checked by the authentication policy.
    #[default]
    Password,
    /// Opaque bytes (a token, an assertion): captured and accepted.
    Token,
    /// Opaque bytes: captured and refused.
    Refuse,
}

/// Compressed protocol (zlib, zstd).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compression {
    /// zlib supported (the `compress` capability must then be advertised).
    #[serde(default)]
    pub zlib: bool,
    /// zstd supported: a client that negotiates `zstd_compression_algorithm` (and not
    /// `compress`, which wins) gets the compressed protocol with zstd frames. Needed for the
    /// capability to be negotiated rather than listed in `greeting.advertised_only`.
    #[serde(default)]
    pub zstd: bool,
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
            zstd: false,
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
    /// Values stored for what `SET` writes, keyed by the written value in lower case (for
    /// example `1`, `on` and `true` stored as `ON`). Values not listed are stored as written.
    #[serde(default)]
    pub values: BTreeMap<String, String>,
    /// Error key answering a session-scope `SET` of this variable (a global-only variable, a
    /// privileged one); `read_only` takes precedence.
    #[serde(default)]
    pub set_error: Option<String>,
    /// Users to whom `set_error` does not apply.
    #[serde(default)]
    pub set_error_exempt: Vec<String>,
    /// Error key answering `SET … = DEFAULT` of this variable.
    #[serde(default)]
    pub default_error: Option<String>,
    /// Warnings a successful `SET` of this variable reports (deprecation notes).
    #[serde(default)]
    pub set_warnings: u16,
    /// Error key answering a `SET` whose literal value is not a key of `values` (`{name}`,
    /// `{value}`). Absent: a value not listed is stored as written. A value that is not a
    /// literal (`@saved`, an expression) is always stored as written.
    #[serde(default)]
    pub invalid_error: Option<String>,
    /// Error key answering `SET GLOBAL` (or `PERSIST`) of a variable that has only a session
    /// value. Absent: the statement changes the session's value.
    #[serde(default)]
    pub global_error: Option<String>,
    /// Only a `GLOBAL` value exists: `SET GLOBAL` changes what `SELECT @@name` reads.
    #[serde(default)]
    pub global_only: bool,
    /// A file-name variable: a value is accepted only when its directory (a relative name is
    /// under the `datadir` variable) is one of these; else `invalid_error` answers. Empty: no
    /// such restriction.
    #[serde(default)]
    pub directories: Vec<String>,
    /// Error key answering a number given to a variable with `directories`.
    #[serde(default)]
    pub type_error: Option<String>,
    /// What kind of value `SET` takes, checked for every value written (also a computed one).
    /// The errors are those of the persona keys `wrong_type`, `wrong_value`,
    /// `truncated_value`, `unknown_engine`, `unknown_time_zone`, `unknown_charset`,
    /// `unknown_collation`, `collation_mismatch` and a list's `unsupported`. The warnings of
    /// the keys `utf8_alias`, `utf8mb3_deprecated` and `utf8mb3_collation` are raised when the
    /// persona has them.
    #[serde(default)]
    pub check: Option<ValueCheck>,
    /// The variable has no `GLOBAL` value: the global listings leave it out, and reading
    /// `@@global.name` answers the persona's `not_global_variable`.
    #[serde(default)]
    pub session_only: bool,
}

/// The kind of value a variable takes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ValueCheck {
    /// An integer (`TRUE` and `FALSE` are 1 and 0). A number outside the limits is cut to
    /// the limit, and one that is not a multiple of `block` rounded down, with the warning
    /// `truncated_value`.
    Integer {
        /// Lowest value.
        min: i64,
        /// Highest value.
        max: u64,
        /// The unit the value is kept in.
        #[serde(default = "one")]
        block: u64,
        /// Error key answering a value outside the limits, instead of cutting it.
        #[serde(default)]
        outside: Option<String>,
    },
    /// A number with a fraction, shown with `places` decimals and cut to the limits.
    Number {
        /// Lowest value, as a decimal literal.
        min: String,
        /// Highest value, as a decimal literal.
        max: String,
        /// Decimals shown.
        places: u8,
        /// Error key for a value above `max`; without one it is cut to `max` with a warning,
        /// as a value below `min` is.
        #[serde(default)]
        above: Option<String>,
    },
    /// One of these names, or its position in the list.
    Enumeration {
        /// Names as the server keeps them.
        values: Vec<String>,
    },
    /// A list of members (`sql_mode`, `log_output`), by name or as the bits of a number.
    Set {
        /// Names by bit; empty for a bit the server does not support.
        members: Vec<String>,
        /// Members that turn others on.
        #[serde(default)]
        expands: BTreeMap<String, Vec<String>>,
        /// An empty list is a value.
        #[serde(default)]
        empty: bool,
        /// Error key for a number with unsupported bits (`{value}`: those bits).
        #[serde(default)]
        unsupported: Option<String>,
    },
    /// A storage engine.
    Engine {
        /// Lower-case name or alias to the name the server keeps.
        names: BTreeMap<String, String>,
    },
    /// `SYSTEM`, an offset from -13:59 to +14:00, or one of these names.
    TimeZone {
        /// Zone names the server has loaded.
        zones: Vec<String>,
    },
    /// A character set of the persona, by name or collation number.
    CharacterSet {
        /// `NULL` is allowed.
        #[serde(default)]
        null: bool,
    },
    /// A collation of the persona, by name or number.
    Collation,
}

fn one() -> u64 {
    1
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
    /// Report that a transaction was begun by a statement, and that it ended. The server
    /// sends this whatever `session_track_transaction_info` says.
    #[serde(default)]
    pub transaction: bool,
    /// Report the schema named in the handshake response in the login OK.
    #[serde(default)]
    pub login_schema: bool,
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
    /// The end-of-result packet: an OK with the EOF header when the client deprecated EOF,
    /// else an EOF; it carries the warning count.
    End,
}

/// Session behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionConfig {
    /// Databases that exist.
    pub databases: Vec<String>,
    /// Those of them whose name ignores case (`information_schema`).
    #[serde(default)]
    pub ignore_case_databases: Vec<String>,
    /// System variables.
    pub variables: Vec<Variable>,
    /// Autocommit at login.
    #[serde(default = "yes")]
    pub autocommit: bool,
    /// A query that holds only comments is answered with OK (and preparing one refused with
    /// `unsupported_prepared`), not with `empty_query`.
    #[serde(default)]
    pub comment_only_ok: bool,
    /// The server's own number in `/*!NNNNN … */` (`80413` for 8.4.13): the content of a
    /// comment with a higher one is not read. Absent: every such comment is code.
    #[serde(default)]
    pub comment_version: Option<u32>,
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
    /// Databases each listed user may use; others get `database_access_denied` (users not
    /// listed may use every database).
    #[serde(default)]
    pub database_access: Vec<DatabaseAccess>,
    /// Diagnostics area (warning counts).
    #[serde(default)]
    pub diagnostics: Diagnostics,
    /// With autocommit off, only a statement containing one of these words (lowercase,
    /// outside literals) opens an implicit transaction, as only statements that use tables
    /// do on MySQL (`SELECT DATABASE()` does not). Empty: every statement does.
    #[serde(default)]
    pub implicit_transaction_words: Vec<String>,
    /// Server-side cursors (`COM_STMT_EXECUTE` with a cursor flag, then `COM_STMT_FETCH`).
    /// Absent: a cursor request on a statement with rows gets `cursor_unsupported`.
    #[serde(default)]
    pub cursors: Option<Cursors>,
    /// Optional result-set metadata: needed for `optional_resultset_metadata` to be
    /// negotiated rather than listed in `greeting.advertised_only`.
    #[serde(default)]
    pub optional_metadata: Option<OptionalMetadata>,
    /// Statements that commit the open transaction, and so end its savepoints.
    #[serde(default)]
    pub implicit_commit: Option<ImplicitCommit>,
    /// What a read-only transaction refuses.
    #[serde(default)]
    pub read_only: Option<ReadOnly>,
}

/// The statements that commit implicitly. A statement the engine does not answer (a miss)
/// commits nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImplicitCommit {
    /// Leading words (lower case).
    pub statements: Vec<Vec<String>>,
    /// Leading words that commit nothing, although `statements` names their start.
    #[serde(default)]
    pub except: Vec<Vec<String>>,
    /// Refusals made while the statement is read: a statement answered with one of these
    /// commits nothing. Any other refusal comes after the commit.
    #[serde(default)]
    pub unless_errors: Vec<u16>,
}

/// What a read-only transaction, or a session set to read only, refuses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadOnly {
    /// The session variable that says the session is read only.
    pub variable: String,
    /// Persona error a refused statement gets.
    pub error: String,
    /// Persona error when the characteristics of the next transaction are set while one is
    /// open.
    pub in_progress_error: String,
    /// The refused statements.
    pub refuses: Vec<ReadOnlyRule>,
    /// Leading words of statements, beside those that name tables and those that end a
    /// transaction, that use up the access mode given to the next transaction alone.
    #[serde(default)]
    pub used_by: Vec<Vec<String>>,
}

/// Statements a read-only transaction refuses in place of the answer they would have got.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadOnlyRule {
    /// Leading words (lower case).
    pub statements: Vec<Vec<String>>,
    /// The statement must also hold one of these word sequences; empty: any statement.
    #[serde(default)]
    pub containing: Vec<Vec<String>>,
    /// Refusals the server makes before it looks at the access mode: these are sent as
    /// they are.
    #[serde(default)]
    pub earlier_errors: Vec<u16>,
}

/// Optional result-set metadata (`optional_resultset_metadata`): the column count carries a
/// `metadata_follows` byte, and a session variable can leave the column definitions out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionalMetadata {
    /// Session variable that selects it.
    pub variable: String,
    /// Values of the variable (case-insensitive) that leave the definitions out; any other
    /// value sends them.
    pub none: Vec<String>,
    /// Without `deprecate_eof`, the EOF that ends the column (or parameter) definitions is
    /// still sent when they are left out.
    #[serde(default = "yes")]
    pub eof_without_metadata: bool,
    /// Error key answering a `SET` of the variable to a value of `none` by a client that did
    /// not ask for optional metadata. Absent: the value is accepted and changes nothing.
    #[serde(default)]
    pub unsupported_error: Option<String>,
}

/// Server-side cursors: the rows of a statement executed with a cursor flag stay on the
/// server and `COM_STMT_FETCH` sends them in batches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursors {
    /// Cursors open at once in a session; a request beyond it gets every row at once.
    #[serde(default = "default_max_cursors")]
    pub max_open: usize,
    /// Bytes of encoded rows all open cursors of a session may hold; beyond it, every row
    /// at once.
    #[serde(default = "default_cursor_bytes")]
    pub max_bytes: usize,
    /// Column flags the definitions of a cursor's result lose (MySQL materialises the rows
    /// into a table without keys).
    #[serde(default)]
    pub clear_column_flags: u16,
    /// The definitions of a cursor's result name the column alias as the original column.
    #[serde(default)]
    pub original_name_from_alias: bool,
}

fn default_max_cursors() -> usize {
    16
}

fn default_cursor_bytes() -> usize {
    16 << 20
}

impl Default for Cursors {
    fn default() -> Self {
        Self {
            max_open: default_max_cursors(),
            max_bytes: default_cursor_bytes(),
            clear_column_flags: 0,
            original_name_from_alias: false,
        }
    }
}

/// Databases some users may use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseAccess {
    /// Users.
    pub users: Vec<String>,
    /// Databases they may use.
    pub databases: Vec<String>,
}

/// The diagnostics area.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostics {
    /// Commands that are not statements (ping, `COM_INIT_DB`, `COM_SET_OPTION`) report the
    /// conditions left by the last statement plus one per later command error, instead of
    /// zero. Statements, `COM_FIELD_LIST` and prepared-statement commands start afresh;
    /// `COM_RESET_CONNECTION` and `COM_CHANGE_USER` clear it.
    #[serde(default)]
    pub carry: bool,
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
            extended_type: None,
            extended_format: None,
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
    /// Once a reply cannot be written, how long, in milliseconds, what the client had already
    /// sent is still read and recorded. Zero reads nothing more.
    #[serde(default = "default_close_grace_ms")]
    pub close_grace_ms: u64,
    /// Bytes read at most from such a client.
    #[serde(default = "default_close_grace_bytes")]
    pub close_grace_bytes: u64,
}

fn default_close_grace_ms() -> u64 {
    2000
}

fn default_close_grace_bytes() -> u64 {
    256 * 1024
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
    /// Session variable holding the timeout in seconds; when set and numeric it replaces
    /// `ms` (`wait_timeout` after `SET SESSION wait_timeout = 2`).
    #[serde(default)]
    pub variable: Option<String>,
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
    "op",
    "rows",
    "affected",
    "warnings",
    "statement",
    "count",
    "expected",
    "max",
    "plugin",
    "value",
    "collation",
    "charset",
    "query",
    "now",
    "now_unix",
    "conn_id",
    "uptime",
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
        if let Some(r) = &self.protocol.replication {
            for (n, reply) in [("register", &r.register), ("dump", &r.dump)] {
                if let CommandReply::Error(k) = reply
                    && !self.errors.contains_key(k)
                {
                    return Err(perr(
                        format!("protocol.replication.{n}"),
                        format!("unknown error `{k}`"),
                    ));
                }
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
        let mut only = 0u32;
        for name in &g.advertised_only {
            only |= caps::by_name(name).ok_or_else(|| {
                perr("greeting.advertised_only", format!("unknown flag `{name}`"))
            })?;
        }
        if only & !advertised != 0 {
            return Err(perr(
                "greeting.advertised_only",
                "every flag must also be in greeting.capabilities",
            ));
        }
        if only & (caps::PROTOCOL_41 | caps::SSL | caps::COMPRESS | caps::PLUGIN_AUTH) != 0 {
            return Err(perr(
                "greeting.advertised_only",
                "protocol_41, ssl, compress and plugin_auth are always negotiated",
            ));
        }
        let advertised = advertised & !only;
        if advertised & caps::OPTIONAL_RESULTSET_METADATA != 0 {
            let Some(m) = &self.session.optional_metadata else {
                return Err(perr(
                    "greeting.capabilities",
                    "`optional_resultset_metadata` needs session.optional_metadata (or \
                     greeting.advertised_only)",
                ));
            };
            if self.variable(&m.variable).is_none() {
                return Err(perr(
                    "session.optional_metadata.variable",
                    format!("`{}` is not a session variable", m.variable),
                ));
            }
        }
        if advertised & caps::MULTI_FACTOR_AUTHENTICATION != 0 && self.auth.factors.is_empty() {
            return Err(perr(
                "greeting.capabilities",
                "`multi_factor_authentication` needs auth.factors (or greeting.advertised_only)",
            ));
        }
        if self.auth.factors.len() > 2 {
            return Err(perr("auth.factors", "at most two further factors"));
        }
        if let Some(p) = &self.auth.parsec {
            if p.iteration_factor > crate::auth::PARSEC_MAX_FACTOR {
                return Err(perr("auth.parsec.iteration_factor", "at most 6"));
            }
            if hex::decode(&p.salt_seed_hex).map_or(true, |s| s.is_empty()) {
                return Err(perr("auth.parsec.salt_seed_hex", "must be non-empty hex"));
            }
        }
        if self.auth.parsec.is_none()
            && (self.auth.default_plugin == Plugin::Parsec
                || self.auth.rules.iter().any(|r| r.plugin == Plugin::Parsec))
        {
            return Err(perr(
                "auth.parsec",
                "needed by a rule that selects `parsec`",
            ));
        }
        for (i, f) in self.auth.factors.iter().enumerate() {
            let p = format!("auth.factors[{i}]");
            if f.plugin.is_empty() || f.plugin.bytes().any(|b| b == 0) {
                return Err(perr(&p, "plugin must be non-empty, without NUL"));
            }
            if hex::decode(&f.data_hex).is_err() {
                return Err(perr(&p, "data_hex is not hex"));
            }
            if !self.errors.contains_key(&f.error) {
                return Err(perr(&p, format!("unknown error `{}`", f.error)));
            }
        }
        if advertised & caps::ZSTD_COMPRESSION_ALGORITHM != 0 && !self.compression.zstd {
            return Err(perr(
                "greeting.capabilities",
                "`zstd_compression_algorithm` needs compression.zstd (or greeting.advertised_only)",
            ));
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
        if self.auth.default_plugin == Plugin::Ed25519 {
            return Err(perr(
                "auth.default_plugin",
                "client_ed25519 is always reached through an authentication switch",
            ));
        }
        // MariaDB extensions.
        if let Some(b) = &self.mariadb.bulk {
            if b.max_rows == 0 {
                return Err(perr("mariadb.bulk.max_rows", "must be positive"));
            }
            need("mariadb.bulk.error", &b.error)?;
            need("mariadb.bulk.result_set_error", &b.result_set_error)?;
            if let Some(k) = &b.not_negotiated_error {
                need("mariadb.bulk.not_negotiated_error", k)?;
            }
            for (i, info) in b.info.iter().enumerate() {
                check_template(&info.message, &format!("mariadb.bulk.info[{i}].message"))?;
            }
            for (i, c) in b.unit_results.iter().flatten().enumerate() {
                if crate::codec::types::by_name(&c.column.type_name).is_none() {
                    return Err(perr(
                        format!("mariadb.bulk.unit_results[{i}].column.type"),
                        "unknown type name",
                    ));
                }
            }
            if b.unit_results.as_ref().is_some_and(Vec::is_empty) {
                return Err(perr("mariadb.bulk.unit_results", "at least one column"));
            }
        }
        for (i, r) in self.auth.rules.iter().enumerate() {
            if let Some(k) = &r.error {
                need(&format!("auth.rules[{i}].error"), k)?;
            }
        }
        if let Some(k) = &self.auth.no_plugin_auth_error {
            need("auth.no_plugin_auth_error", k)?;
        }
        if let Some(r) = &self.session.read_only {
            need("session.read_only.error", &r.error)?;
            need("session.read_only.in_progress_error", &r.in_progress_error)?;
        }
        if !self.session.database_access.is_empty() {
            need("session.database_access", "database_access_denied")?;
        }
        if let Some(k) = &self.protocol.empty_packet_error {
            need("protocol.empty_packet_error", k)?;
        }
        for (code, k) in &self.protocol.empty_body_errors {
            need(&format!("protocol.empty_body_errors.{code}"), k)?;
        }
        for (code, k) in &self.protocol.command_errors {
            need(&format!("protocol.command_errors.{code}"), k)?;
        }
        let cs = &self.charsets;
        for (name, k) in &cs.refused_client {
            need(&format!("charsets.refused_client.{name}"), k)?;
        }
        for c in &cs.collations {
            if !cs.sets.contains_key(&c.charset) {
                return Err(perr(
                    format!("charsets.collations.{}", c.id),
                    format!("character set `{}` is not in charsets.sets", c.charset),
                ));
            }
        }
        for (name, s) in &cs.sets {
            if s.maxlen == 0 || !cs.collations.iter().any(|c| c.name == s.default_collation) {
                return Err(perr(
                    format!("charsets.sets.{name}"),
                    "maxlen must be positive and the default collation listed",
                ));
            }
        }
        if let Some(v) = &cs.results_variable
            && self.variable(v).is_none()
        {
            return Err(perr("charsets.results_variable", "not a session variable"));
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
            let keys = [
                &v.set_error,
                &v.default_error,
                &v.invalid_error,
                &v.global_error,
                &v.type_error,
            ];
            for k in keys.into_iter().flatten() {
                need(&format!("session.variables[{i}]"), k)?;
            }
            if let Some(check) = &v.check {
                let at = format!("session.variables[{i}].check");
                let keys: &[&str] = match check {
                    ValueCheck::Integer { block, outside, .. } => {
                        if *block == 0 {
                            return Err(perr(at, "`block` must be positive"));
                        }
                        if let Some(k) = outside {
                            need(&at, k)?;
                        }
                        &["wrong_type", "truncated_value"]
                    }
                    ValueCheck::Number {
                        min, max, above, ..
                    } => {
                        if min.parse::<f64>().is_err() || max.parse::<f64>().is_err() {
                            return Err(perr(at, "`min` and `max` must be numbers"));
                        }
                        if let Some(k) = above {
                            need(&at, k)?;
                        }
                        &["wrong_type", "truncated_value"]
                    }
                    ValueCheck::Enumeration { .. } => &["wrong_value"],
                    ValueCheck::Set {
                        members,
                        unsupported,
                        ..
                    } => {
                        if members.len() > 64 {
                            return Err(perr(at, "at most 64 members"));
                        }
                        if let Some(k) = unsupported {
                            need(&at, k)?;
                        }
                        &["wrong_type", "wrong_value"]
                    }
                    ValueCheck::Engine { .. } => &["wrong_type", "wrong_value", "unknown_engine"],
                    ValueCheck::TimeZone { .. } => {
                        &["wrong_type", "wrong_value", "unknown_time_zone"]
                    }
                    ValueCheck::CharacterSet { .. } => &["wrong_value", "unknown_charset"],
                    ValueCheck::Collation => {
                        &["wrong_value", "unknown_collation", "collation_mismatch"]
                    }
                };
                for k in keys {
                    need(&at, k)?;
                }
            }
            if v.session_only {
                need(&format!("session.variables[{i}]"), "not_global_variable")?;
            }
            if !v.directories.is_empty() && v.invalid_error.is_none() {
                return Err(perr(
                    format!("session.variables[{i}]"),
                    "`directories` needs `invalid_error`",
                ));
            }
        }
        if let Some(k) = self
            .session
            .optional_metadata
            .as_ref()
            .and_then(|m| m.unsupported_error.as_ref())
        {
            need("session.optional_metadata.unsupported_error", k)?;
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
        if l.close_grace_ms > 60_000 {
            return Err(perr("limits.close_grace_ms", "must be at most 60000"));
        }
        if l.close_grace_bytes > 1 << 24 {
            return Err(perr("limits.close_grace_bytes", "must be at most 16 MiB"));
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

    /// MariaDB extended capability bits the engine acts upon: those advertised in
    /// `greeting.extended_capabilities` whose `mariadb` section is configured, and none when
    /// the greeting keeps `long_password` (no extended word is exchanged then).
    pub fn acted_ext_caps(&self) -> u32 {
        use crate::codec::ext_caps as x;
        if self.capabilities() & caps::LONG_PASSWORD != 0 {
            return 0;
        }
        let m = &self.mariadb;
        let mut acted = 0;
        if let Some(b) = &m.bulk {
            acted |= x::STMT_BULK_OPERATIONS;
            if b.unit_results.is_some() {
                acted |= x::BULK_UNIT_RESULTS;
            }
        }
        if m.extended_metadata {
            acted |= x::EXTENDED_METADATA;
        }
        if m.cache_metadata.is_some() {
            acted |= x::CACHE_METADATA;
        }
        acted & self.greeting.extended_capabilities
    }

    /// Capability bits advertised but never negotiated.
    pub fn advertised_only(&self) -> u32 {
        self.greeting
            .advertised_only
            .iter()
            .filter_map(|n| caps::by_name(n))
            .fold(0, |a, b| a | b)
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
