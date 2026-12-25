//! The TDS persona: every byte, ordering, code, text, limit and timing an attacker could
//! fingerprint. The engine holds no product text; fields are required unless documented
//! otherwise, so a persona always states the behaviour instead of inheriting a default.

use std::collections::BTreeMap;
use std::time::Duration;

use rsh_base::Env;
use serde::{Deserialize, Serialize};

use crate::spec::{HexBytes, TokenSpec, check};

/// An inconsistent persona.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid TDS persona at `{path}`: {reason}")]
pub struct PersonaError {
    /// Dotted path of the offending field.
    pub path: String,
    /// What is wrong.
    pub reason: String,
}

fn perr(path: impl Into<String>, reason: impl Into<String>) -> PersonaError {
    PersonaError {
        path: path.into(),
        reason: reason.into(),
    }
}

/// Complete description of one SQL Server build as served by one decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdsPersona {
    /// Names.
    pub identity: Identity,
    /// Packet framing of server messages.
    pub framing: Framing,
    /// Pre-login exchange.
    pub prelogin: PreloginConfig,
    /// Encryption negotiation.
    pub encryption: EncryptionConfig,
    /// TLS carriage.
    pub tls: TlsConfig,
    /// Login and authentication.
    pub login: LoginConfig,
    /// Behaviour after login.
    pub session: SessionConfig,
    /// Bounds.
    pub limits: Limits,
    /// Timeouts.
    pub timeouts: Timeouts,
    /// Response delays.
    pub pacing: Pacing,
    /// Multiple active result sets (SMP framing after login). Absent: SMP packets are not
    /// recognised (today's behaviour).
    #[serde(default)]
    pub mars: Option<MarsConfig>,
    /// Bulk-load (`BULK_LOAD` message) answer. Absent: bulk-load data is answered as a miss,
    /// and still decoded for the handler.
    #[serde(default)]
    pub bulk_load: Option<BulkLoadConfig>,
    /// When requests are passed to the handler's relay (a real twin).
    #[serde(default)]
    pub relay: RelayMode,
}

/// SMP (session multiplexing, [MC-SMP]) after login, when the pre-login answer offers MARS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarsConfig {
    /// Receive window the server grants: the client may send `window` DATA packets beyond
    /// the last one received.
    pub window: u32,
    /// Whether a FIN from the client is answered with a FIN.
    pub answer_fin: bool,
    /// Open SMP sessions at once; a SYN beyond them ends the connection.
    #[serde(default = "default_mars_sessions")]
    pub max_sessions: usize,
    /// Most messages read ahead while waiting for the client's window to open.
    #[serde(default = "default_mars_backlog")]
    pub max_backlog: usize,
}

fn default_mars_sessions() -> usize {
    16
}

fn default_mars_backlog() -> usize {
    64
}

/// The answer to a bulk load.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulkLoadConfig {
    /// Tokens sent after the data; `{rows}` renders the number of rows received (use it in a
    /// `raw` substitution for the `DONE` row count).
    pub response: Vec<TokenSpec>,
    /// Tokens sent when the data does not decode (`None`: the `response`).
    #[serde(default)]
    pub malformed: Option<Vec<TokenSpec>>,
    /// Rows kept for the handler (the count goes on).
    #[serde(default = "default_bulk_rows")]
    pub max_rows: usize,
    /// Characters kept per value for the handler.
    #[serde(default = "default_bulk_value")]
    pub max_value_chars: usize,
}

fn default_bulk_rows() -> usize {
    1000
}

fn default_bulk_value() -> usize {
    1024
}

/// When a request goes to the handler's [`crate::BatchRelay`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayMode {
    /// Never (default).
    #[default]
    Never,
    /// Only what the responder misses.
    OnMiss,
    /// Every batch and RPC before the responder (builtins excepted); a declined relay falls
    /// back to the responder.
    First,
}

/// Names rendered by `{server}`, `{instance}`, `{machine}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// Server name as it appears in messages.
    pub server_name: String,
    /// Instance name.
    pub instance: String,
    /// Machine name.
    pub machine_name: String,
}

/// Which session identifier goes into packet headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeaderSpid {
    /// Zero.
    Zero,
    /// The session identifier.
    Session,
}

/// How packet identifiers advance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketIdMode {
    /// Restart at `first_packet_id` for each message.
    PerMessage,
    /// Keep counting across messages.
    PerConnection,
    /// Every packet carries `first_packet_id`.
    Constant,
}

/// Packet framing of server messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Framing {
    /// Packet size before the login negotiates one.
    pub initial_packet_size: u32,
    /// Range of session identifiers drawn per connection.
    pub spid_min: u16,
    /// Upper bound (inclusive).
    pub spid_max: u16,
    /// SPID in the header of the pre-login response.
    pub prelogin_spid: HeaderSpid,
    /// SPID in the header of the login response.
    pub login_spid: HeaderSpid,
    /// SPID in headers after login.
    pub session_spid: HeaderSpid,
    /// Packet identifier progression.
    pub packet_id: PacketIdMode,
    /// First packet identifier.
    pub first_packet_id: u8,
    /// A packet of another type inside a message goes on with that message, whose type is
    /// that of its first packet (`false`: a framing violation).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub any_type_continues: bool,
}

/// A behaviour for input the product does not accept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reaction {
    /// Tokens sent (none: silent).
    #[serde(default)]
    pub tokens: Vec<TokenSpec>,
    /// Close the connection afterwards.
    pub close: bool,
    /// Delay before reacting.
    #[serde(default)]
    pub delay: DelaySpec,
    /// What becomes of a connection that is not closed (default: it carries on).
    #[serde(default, skip_serializing_if = "Then::is_continue")]
    pub then: Then,
}

/// What becomes of a connection after a reaction that does not close it.
///
/// Only the pre-login and login stages honour `swallow` and `close_on_next`: in them nothing is
/// sent any more, and a login record that still arrives is recorded as a credential that was
/// not decided.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Then {
    /// Carry on: the next message is read as usual.
    #[default]
    Continue,
    /// Read and discard everything that follows, without a word, until the login timeout.
    Swallow,
    /// Close without a word when the next message arrives.
    CloseOnNext,
}

impl Then {
    /// The default, which need not be written.
    pub fn is_continue(&self) -> bool {
        *self == Then::Continue
    }
}

/// A [`Reaction`] for some packet types.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeReaction {
    /// Packet types it covers (empty: every type).
    #[serde(default)]
    pub types: Vec<u8>,
    /// What to do.
    pub reaction: Reaction,
}

/// A uniform delay range in milliseconds (`{}` means none).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelaySpec {
    /// Minimum.
    #[serde(default)]
    pub min_ms: u64,
    /// Maximum.
    #[serde(default)]
    pub max_ms: u64,
}

impl DelaySpec {
    /// Draws a delay from the range.
    pub fn draw(&self, env: &dyn Env) -> Duration {
        if self.max_ms <= self.min_ms {
            return Duration::from_millis(self.min_ms);
        }
        let span = self.max_ms - self.min_ms + 1;
        let r = u64::from_le_bytes(rsh_base::random_array::<8>(env));
        Duration::from_millis(self.min_ms + r % span)
    }

    fn check(&self, path: &str) -> Result<(), PersonaError> {
        if self.max_ms != 0 && self.max_ms < self.min_ms {
            return Err(perr(path, "max_ms below min_ms"));
        }
        Ok(())
    }
}

/// Value of one pre-login response option.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PreloginValue {
    /// Fixed bytes.
    Hex(HexBytes),
    /// The encryption answer chosen by `encryption`.
    Encryption,
    /// `len` random bytes (nonce).
    Random {
        /// Length.
        len: u16,
    },
    /// Never answered, even when the client sends the option (meaningful with
    /// `order: client`).
    Omit,
}

/// When an option is included.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionWhen {
    /// Always.
    #[default]
    Always,
    /// Only if the client sent the same option.
    ClientSent,
}

/// One pre-login response option.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreloginItem {
    /// Option token.
    pub token: u8,
    /// Value.
    pub value: PreloginValue,
    /// Condition (default: always).
    #[serde(default)]
    pub when: OptionWhen,
}

/// In which order the options of the pre-login response come.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionOrder {
    /// The order of `prelogin.response`.
    #[default]
    Persona,
    /// The order of the client's request: one answer per option it sent (a repeated option is
    /// answered again), with the value `prelogin.response` gives that token. `when` does not
    /// apply.
    Client,
}

/// With `order: client`, the answer to an option `prelogin.response` does not list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unlisted {
    /// Left out.
    #[default]
    Omit,
    /// Answered with an empty value.
    Empty,
}

/// Pre-login exchange.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreloginConfig {
    /// Response options, in order.
    pub response: Vec<PreloginItem>,
    /// Order of the response options.
    #[serde(default)]
    pub order: OptionOrder,
    /// Options the response does not list, with `order: client`.
    #[serde(default)]
    pub unlisted: Unlisted,
    /// A pre-login without any option (only the terminator). `None`: answered like any other.
    #[serde(default)]
    pub on_empty: Option<Reaction>,
    /// A pre-login message with no payload at all. `None`: as `on_malformed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_empty_payload: Option<Reaction>,
    /// A pre-login message whose option table has no terminator. `None`: as `on_malformed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_unterminated: Option<Reaction>,
    /// Reactions by packet type to an unexpected packet before the pre-login (first match
    /// wins; `unexpected` otherwise).
    #[serde(default)]
    pub before_prelogin: Vec<TypeReaction>,
    /// The same between the pre-login and the login record.
    #[serde(default)]
    pub before_login: Vec<TypeReaction>,
    /// Most options accepted in a request.
    pub max_options: usize,
    /// Pre-login that does not parse.
    pub on_malformed: Reaction,
    /// A second pre-login after the first.
    pub on_repeat: Reaction,
    /// A login record without pre-login. `None`: process it.
    #[serde(default)]
    pub without_prelogin: Option<Reaction>,
    /// A pre-7.0 login packet.
    pub legacy_login: Reaction,
    /// Any other packet type before login.
    pub unexpected: Reaction,
}

/// What follows the pre-login response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncMode {
    /// No TLS.
    None,
    /// TLS for the login record only.
    LoginOnly,
    /// TLS for the whole connection.
    Full,
    /// Close after the pre-login response.
    Close,
}

/// One encryption rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionAnswer {
    /// Client value (after masking the client-certificate bit if configured).
    pub client: u8,
    /// Server answer.
    pub answer: u8,
    /// What follows.
    pub mode: EncMode,
    /// Whether the pre-login response is sent at all (`false` needs `mode: close`).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub reply: bool,
}

/// Default encryption rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionDefault {
    /// Server answer.
    pub answer: u8,
    /// What follows.
    pub mode: EncMode,
    /// Whether the pre-login response is sent at all (`false` needs `mode: close`).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub reply: bool,
}

fn default_true() -> bool {
    true
}

fn is_true(v: &bool) -> bool {
    *v
}

/// Encryption negotiation as a table from the client's value to the server's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionConfig {
    /// Rules by client value.
    pub answers: Vec<EncryptionAnswer>,
    /// Rule for other values (and for a missing option, unless `missing` is given).
    pub otherwise: EncryptionDefault,
    /// Strip the client-certificate bit (`0x80`) before looking the value up.
    pub mask_client_cert_bit: bool,
    /// Rule for a pre-login without an encryption option.
    #[serde(default)]
    pub missing: Option<EncryptionDefault>,
}

impl EncryptionConfig {
    /// Rule for a client value.
    pub fn rule(&self, client: Option<u8>) -> (u8, EncMode) {
        let (answer, mode, _) = self.decide(client);
        (answer, mode)
    }

    /// What a client gets whose ENCRYPTION option is there but holds no value.
    pub fn unreadable(&self) -> (u8, EncMode, bool) {
        let d = &self.otherwise;
        (d.answer, d.mode, d.reply)
    }

    /// Rule for a client value, and whether the pre-login response is sent.
    pub fn decide(&self, client: Option<u8>) -> (u8, EncMode, bool) {
        let otherwise = |d: &EncryptionDefault| (d.answer, d.mode, d.reply);
        let Some(mut v) = client else {
            return otherwise(self.missing.as_ref().unwrap_or(&self.otherwise));
        };
        if self.mask_client_cert_bit {
            v &= 0x7F;
        }
        self.answers.iter().find(|a| a.client == v).map_or_else(
            || otherwise(&self.otherwise),
            |a| (a.answer, a.mode, a.reply),
        )
    }
}

/// TLS before pre-login (protocol 8.0 "strict").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrictMode {
    /// Not offered: a TLS record is an unexpected packet.
    Disabled,
    /// Offered when the first byte is a TLS handshake record.
    Accept,
    /// Required: anything else gets `strict_violation`.
    Require,
}

/// TLS carriage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Packet type of server packets carrying the in-protocol handshake.
    pub handshake_packet_type: u8,
    /// Largest such packet, header included.
    pub handshake_packet_size: usize,
    /// Strict mode.
    pub strict: StrictMode,
    /// Reaction to a non-TLS first packet when strict mode is required.
    pub strict_violation: Reaction,
    /// During the in-protocol handshake, accept a client that stops wrapping its TLS records
    /// in pre-login packets before the server considers the handshake finished (some clients
    /// do this with TLS 1.3, sending their last flight unwrapped). Optional, default `false`:
    /// such a client is disconnected.
    #[serde(default)]
    pub accept_raw_records: bool,
}

/// A failed login.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Failure {
    /// Tokens sent.
    pub tokens: Vec<TokenSpec>,
    /// Delay before sending them.
    #[serde(default)]
    pub delay: DelaySpec,
    /// Close afterwards.
    pub close: bool,
    /// The state the product records internally for this reason (reported in events, not
    /// sent).
    #[serde(default)]
    pub logged_state: Option<u8>,
}

/// Failures by reason.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Failures {
    /// The login name is not a known account.
    pub unknown_user: Failure,
    /// Known account, wrong password.
    pub wrong_password: Failure,
    /// Empty login name without integrated authentication.
    pub empty_user: Failure,
    /// Integrated authentication rejected.
    pub integrated_rejected: Failure,
    /// Integrated authentication not available.
    pub integrated_unavailable: Failure,
    /// Federated token rejected.
    pub fedauth_rejected: Failure,
    /// Federated authentication not available.
    pub fedauth_unavailable: Failure,
    /// The requested database does not exist (after authentication).
    pub unknown_database: Failure,
    /// The client's protocol version is below every rule.
    pub unsupported_version: Failure,
    /// The requested packet size is refused.
    pub bad_packet_size: Failure,
    /// A password login with an empty password, refused whatever the authentication policy
    /// says. `None`: an empty password is decided like any other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empty_password: Option<Failure>,
    /// A login that asks for a new password, refused whatever the authentication policy says.
    /// `None`: it is decided like any other login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_change: Option<Failure>,
}

/// Account lockout after repeated failures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lockout {
    /// Failures within the window that lock the account.
    pub threshold: u32,
    /// Window in seconds.
    pub window_secs: u64,
    /// Answer while locked (even with the right password).
    pub failure: Failure,
}

/// Protocol version answered for clients at or above a version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionRule {
    /// Smallest client version this rule covers.
    pub min_client: u32,
    /// Largest client version this rule covers (`None`: no upper bound).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_client: Option<u32>,
    /// Version announced in `LOGINACK`.
    pub answer: u32,
}

/// `LOGINACK` content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginAckSpec {
    /// Interface byte.
    pub interface: u8,
    /// Program name.
    pub prog_name: String,
    /// Program version (four bytes).
    pub prog_version: HexBytes,
}

/// Packet-size negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketSizeRule {
    /// Smallest accepted.
    pub min: u32,
    /// Largest accepted.
    pub max: u32,
    /// Size used when the client asks for 0.
    pub zero_means: u32,
    /// Out of range: clamp (`true`) or fail with `failures.bad_packet_size`.
    pub clamp: bool,
    /// The negotiated size is rounded down to a multiple of this (default 1: as asked).
    #[serde(default = "default_multiple")]
    pub multiple_of: u32,
}

fn default_multiple() -> u32 {
    1
}

/// A feature acknowledgement sent when the client requested the feature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeatureAck {
    /// Feature identifier.
    pub id: u8,
    /// Acknowledgement data.
    pub data: HexBytes,
}

/// Federated authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FedAuthConfig {
    /// STS URL sent in `FEDAUTHINFO`.
    pub sts_url: String,
    /// SPN sent in `FEDAUTHINFO`.
    pub spn: String,
    /// Response carrying `FEDAUTHINFO` (MSAL workflow).
    pub info_response: Vec<TokenSpec>,
}

/// Integrated authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SspiConfig {
    /// Offered at all.
    pub enabled: bool,
    /// Most client tokens per exchange.
    pub max_legs: u32,
    /// A login record that sets the integrated-security flag but carries no token is read as
    /// a password login.
    #[serde(default)]
    pub ignore_empty: bool,
}

/// Login and authentication.
/// The longest names a login record may hold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldLimit {
    /// Characters each of host name, user name, password, application name, server name,
    /// library name, language and database name may have.
    pub max_chars: u16,
    /// For a record with a longer one.
    pub reaction: Reaction,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginConfig {
    /// A login record that does not parse.
    pub malformed: Reaction,
    /// A login record with a NUL character in one of its texts or passwords; the credential
    /// is recorded and not decided. `None`: the character is part of the text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedded_nul: Option<Reaction>,
    /// Version rules, highest first.
    pub versions: Vec<VersionRule>,
    /// `LOGINACK`.
    pub login_ack: LoginAckSpec,
    /// Tokens of a successful login, in order (include `login_ack`).
    pub success: Vec<TokenSpec>,
    /// Database when the client names none.
    pub default_database: String,
    /// Databases that exist.
    pub databases: Vec<String>,
    /// Database names compare without case.
    pub database_case_insensitive: bool,
    /// Session language.
    pub language: String,
    /// Packet size negotiation.
    pub packet_size: PacketSizeRule,
    /// Feature acknowledgements.
    #[serde(default)]
    pub feature_acks: Vec<FeatureAck>,
    /// Failures.
    pub failures: Failures,
    /// Lockout. Absent: no lockout.
    #[serde(default)]
    pub lockout: Option<Lockout>,
    /// Integrated authentication.
    pub sspi: SspiConfig,
    /// A federated-authentication feature in the login record is passed over, and the login
    /// goes on with its user and password.
    #[serde(default)]
    pub ignore_fedauth: bool,
    /// A login record shorter than the fixed part of the oldest form (86 bytes). `None`: as
    /// `malformed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malformed_short: Option<Reaction>,
    /// A login message with no payload. `None`: as `malformed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malformed_empty: Option<Reaction>,
    /// A login record with a name longer than the server takes: its credential is recorded
    /// and the reaction follows without the login being answered. `None`: no such limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_limit: Option<FieldLimit>,
    /// Federated authentication. Absent: `failures.fedauth_unavailable`.
    #[serde(default)]
    pub fedauth: Option<FedAuthConfig>,
}

impl LoginConfig {
    /// Version announced for a client version, if any rule covers it.
    pub fn version_for(&self, client: u32) -> Option<u32> {
        self.versions
            .iter()
            .find(|r| client >= r.min_client && r.max_client.is_none_or(|max| client <= max))
            .map(|r| r.answer)
    }

    /// Canonical name of a database, if it exists.
    pub fn find_database(&self, name: &str) -> Option<&str> {
        self.databases
            .iter()
            .find(|d| {
                if self.database_case_insensitive {
                    d.eq_ignore_ascii_case(name)
                } else {
                    d.as_str() == name
                }
            })
            .map(String::as_str)
    }
}

/// Behaviour after login.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionConfig {
    /// `USE <db>` for an existing database.
    pub use_database: Vec<TokenSpec>,
    /// `USE <db>` for a missing database.
    pub use_unknown_database: Vec<TokenSpec>,
    /// A batch made only of `SET` statements.
    pub set_batch: Vec<TokenSpec>,
    /// `BEGIN TRAN` alone.
    pub begin_transaction: Vec<TokenSpec>,
    /// `COMMIT` alone.
    pub commit_transaction: Vec<TokenSpec>,
    /// `ROLLBACK` alone.
    pub rollback_transaction: Vec<TokenSpec>,
    /// Transaction-manager begin.
    pub tm_begin: Vec<TokenSpec>,
    /// Transaction-manager commit.
    pub tm_commit: Vec<TokenSpec>,
    /// Transaction-manager rollback.
    pub tm_rollback: Vec<TokenSpec>,
    /// Answer to an attention.
    pub attention: Vec<TokenSpec>,
    /// Prepended to the response of a message with the reset-connection bit.
    pub reset_ack: Vec<TokenSpec>,
    /// Answer to anything no responder knows (a miss).
    pub miss: Vec<TokenSpec>,
    /// Malformed request.
    pub malformed: Reaction,
    /// Unexpected packet type after login.
    pub unexpected: Reaction,
    /// Whether a message carrying the ignore status bit is dropped unanswered (default), or
    /// processed like any other.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub honour_ignore_status: bool,
    /// With several `SET` statements in one batch, the tokens for each but the last (which
    /// gets `set_batch`). `None`: one `set_batch` for the whole batch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_batch_more: Option<Vec<TokenSpec>>,
    /// A batch that is only `SET LANGUAGE` naming the server's own `login.language`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_language: Option<Vec<TokenSpec>>,
    /// `COMMIT` with no open transaction. `None`: as `commit_transaction`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_without_transaction: Option<Vec<TokenSpec>>,
    /// `ROLLBACK` with no open transaction. `None`: as `rollback_transaction`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_without_transaction: Option<Vec<TokenSpec>>,
    /// Transaction-manager begin that names an isolation level. `None`: as `tm_begin`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tm_begin_isolation: Option<Vec<TokenSpec>>,
    /// Transaction-manager save-point request. `None`: `miss`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tm_save: Option<Vec<TokenSpec>>,
    /// Transaction-manager request of a type the engine does not know (`{request_type}`).
    /// `None`: `miss`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tm_unknown: Option<Vec<TokenSpec>>,
    /// A SQL batch whose text has an odd number of bytes. `None`: the text is read as far as
    /// it goes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_odd_length: Option<Vec<TokenSpec>>,
    /// An RPC with a parameter of a data type that does not exist (`{param_number}`,
    /// `{param_name}`, `{param_type}` in two hexadecimal digits). `None`: the call is
    /// answered with what was decoded of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_unknown_type: Option<Vec<TokenSpec>>,
    /// The data types a parameter of an RPC may have: a parameter of another one the engine
    /// can read is answered with `rpc_unknown_type` all the same. `None`: all of those.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_parameter_types: Option<Vec<u8>>,
    /// Calls by procedure identifier whose answer is the same whatever their parameters.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub proc_id_answers: BTreeMap<u16, Vec<TokenSpec>>,
    /// Transaction descriptors: counted per connection as configured. `None`: random.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction_ids: Option<TransactionIds>,
    /// Prepared statements (`sp_prepare`, `sp_prepexec`, `sp_execute`, `sp_unprepare`): the
    /// engine hands out handles and gives the responder the statement behind a handle.
    /// `None`: no handles are kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared: Option<PreparedConfig>,
    /// A procedure call no responder knows. `None`: `miss`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_miss: Option<Vec<TokenSpec>>,
    /// A call by a well-known identifier that does not exist. `None`: asked of the responder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_proc_id: Option<Vec<TokenSpec>>,
    /// Every `SET LANGUAGE` statement is answered with `set_language`, whatever language it
    /// names and whatever stands beside it (`false`: only a batch of that one statement
    /// naming `login.language`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub set_language_any: bool,
    /// Transaction names and save points in batches. `None`: a name after `BEGIN`, `COMMIT`
    /// or `ROLLBACK` is not looked at, and `SAVE` is left to the responder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_transaction_names: Option<BatchTransactionNames>,
    /// A rollback to a save point forgets that save point as well as the later ones
    /// (`false`: it stays and can be rolled back to again).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rollback_consumes_savepoint: bool,
    /// `SET ROWCOUNT n` limits every result to `n` rows: those of statements and those of
    /// procedures.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub honour_rowcount: bool,
    /// Which `SET` options and isolation levels exist. `None`: every `SET` batch is answered
    /// with `set_batch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_options: Option<SetOptionsConfig>,
    /// Under `SET NOCOUNT ON` no `DONE` carries the row-count flag, and a `DONEINPROC` that
    /// counted no rows is left out.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub honour_nocount: bool,
    /// Transaction-manager requests beyond a plain begin, commit and rollback. `None`: the
    /// transaction name, save points, new-transaction flag and payload length are not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction_manager: Option<TransactionManagerConfig>,
    /// What an error in an answer does to an open transaction. `None`: nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_in_transaction: Option<ErrorInTransaction>,
    /// A message with the bit that resets the connection but keeps its transaction. `None`:
    /// reset like any other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_skip_transaction: Option<ResetSkipTransaction>,
    /// Procedures that carry a statement, which the engine runs like a batch when no exchange
    /// answers the call. `None`: the responder only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_statement: Option<RpcStatement>,
}

/// The `SET` options there are.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetOptionsConfig {
    /// Words that may follow `SET` (upper case).
    pub known: Vec<String>,
    /// What `SET TRANSACTION ISOLATION LEVEL` accepts (upper case, single spaces). Another
    /// level is left to the responder.
    pub isolation_levels: Vec<String>,
    /// Answer to a batch that sets an option there is not (`{option}`).
    pub unknown: Vec<TokenSpec>,
    /// Options that take only the words `ON` and `OFF` (upper case): `SET` with another value
    /// is answered with `unknown`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub switches: Vec<String>,
    /// Options whose value is an unsigned number (upper case): a batch that sets one to
    /// anything else, a quoted number too, is left to the responder.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub counts: Vec<String>,
    /// The largest number one of `counts` takes; a larger one is left to the responder.
    /// Absent: any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count_max: Option<u64>,
    /// Answers that are not `set`, by the word after `SET` (upper case), for a batch of that
    /// one statement.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub answers: BTreeMap<String, Vec<TokenSpec>>,
}

/// The two halves of an answer that ends one transaction and begins the next.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndAndBegin {
    /// Rendered with the descriptor of the transaction that ends.
    pub end: Vec<TokenSpec>,
    /// Rendered with the descriptor of the one that begins.
    pub begin: Vec<TokenSpec>,
}

/// Transaction-manager behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionManagerConfig {
    /// Commit with no open transaction.
    pub commit_without_transaction: Vec<TokenSpec>,
    /// Rollback with no open transaction.
    pub rollback_without_transaction: Vec<TokenSpec>,
    /// Commit that asks for a new transaction.
    pub commit_and_begin: EndAndBegin,
    /// Rollback that asks for a new transaction.
    pub rollback_and_begin: EndAndBegin,
    /// Commit with no open transaction that asks for a new one.
    pub commit_without_and_begin: EndAndBegin,
    /// Rollback with no open transaction that asks for a new one.
    pub rollback_without_and_begin: EndAndBegin,
    /// Sent first when the new transaction names an isolation level.
    pub isolation_prefix: Vec<TokenSpec>,
    /// A begin at one of these levels is answered so, and begins nothing.
    pub refused_isolation: BTreeMap<u8, Vec<TokenSpec>>,
    /// The highest isolation level there is.
    pub max_isolation: u8,
    /// A begin at a level above it (`{isolation}`).
    pub invalid_isolation: Vec<TokenSpec>,
    /// A save point in a transaction.
    pub save: Vec<TokenSpec>,
    /// A save point with no open transaction.
    pub save_without_transaction: Vec<TokenSpec>,
    /// Rollback to a save point that was made (`{savepoint}`).
    pub rollback_savepoint: Vec<TokenSpec>,
    /// Rollback to one that was not (`{savepoint}`).
    pub unknown_savepoint: Vec<TokenSpec>,
    /// A name with an odd number of bytes.
    pub odd_name: Vec<TokenSpec>,
    /// The longest name, in bytes, of a transaction or save point. Absent: any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_name_bytes: Option<u16>,
    /// A request holding a longer one (`{name_length}`, in bytes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub name_too_long: Vec<TokenSpec>,
    /// After a longer name in any request but a begin nothing more is answered: the
    /// connection is closed on the next request.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub long_name_closes: bool,
    /// A begin, commit or rollback too short for what it must hold.
    pub short_request: Reaction,
    /// Save points remembered per transaction (the oldest is forgotten beyond it).
    pub max_savepoints: u16,
}

/// Transaction names and save points in batches. Names are compared character for character,
/// with each other and with those of transaction-manager requests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchTransactionNames {
    /// The longest name, in characters.
    pub max_length: u16,
    /// `BEGIN`, `SAVE` or `ROLLBACK` with a longer one (`{savepoint}`, `{name_length}`).
    pub too_long: Vec<TokenSpec>,
    /// `BEGIN`, `SAVE` or `ROLLBACK` with a variable for a name (`{savepoint}`).
    pub variable: Vec<TokenSpec>,
    /// A save point in a transaction.
    pub save: Vec<TokenSpec>,
    /// A save point with no open transaction.
    pub save_without_transaction: Vec<TokenSpec>,
    /// Rollback to a save point that was made (`{savepoint}`).
    pub rollback_savepoint: Vec<TokenSpec>,
    /// Rollback to a name that is neither a save point nor that of the transaction.
    pub unknown_savepoint: Vec<TokenSpec>,
    /// Rollback to a name with no open transaction.
    pub rollback_name_without_transaction: Vec<TokenSpec>,
    /// Save points remembered per transaction (the oldest is forgotten beyond it).
    pub max_savepoints: u16,
}

/// What an error does to an open transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorInTransaction {
    /// A statement no responder knows leaves the transaction open: the server it imitates
    /// would have run most of them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keep_on_miss: bool,
    /// Error numbers that leave the transaction open.
    pub keep: Vec<i32>,
    /// An error whose message holds one of these ends the transaction without a word.
    pub silent: Vec<String>,
    /// Any other error ends it with these tokens before the error (`{transaction}` as in
    /// `env_change_bytes`).
    pub notice: Vec<TokenSpec>,
    /// A remote procedure call the engine refuses by its own checks (parameter types and
    /// count, handles, procedure numbers) is refused before anything runs and leaves the
    /// transaction open.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub checks_keep: bool,
    /// Rules whose answer to a remote procedure call leaves it open for the same reason.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keep_rules: Vec<String>,
    /// Error numbers after which, with a transaction open, nothing more is answered: the
    /// connection is closed on the next request.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub close: Vec<i32>,
}

/// The reset-but-keep-the-transaction request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResetSkipTransaction {
    /// The answer; the request itself is not looked at. With the plain reset bit as well,
    /// the reset and its acknowledgement come first.
    pub tokens: Vec<TokenSpec>,
    /// Without the plain reset bit and inside a transaction, the next message closes the
    /// connection.
    pub close_next_in_transaction: bool,
}

/// Procedures that carry a statement (`sp_executesql`, `sp_prepare`, `sp_prepexec`,
/// `sp_execute`, `sp_unprepare`), run by the engine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcStatement {
    /// Prefixes (lower case) that name a statement procedure from anywhere: left off the name
    /// of one before it is matched.
    pub qualifiers: Vec<String>,
    /// After the answer to a statement that ran (`return_status`, `done_proc`).
    pub success: Vec<TokenSpec>,
    /// The same for `sp_prepare` and `sp_prepexec`, which hand back `{handle}`.
    pub success_with_handle: Vec<TokenSpec>,
    /// Errors after which the procedure still returns as if the statement had run.
    pub statement_errors: Vec<i32>,
    /// Parameters each procedure needs at least: a statement procedure however it is called,
    /// any other one when it is called by its identifier.
    pub minimum_parameters: BTreeMap<String, u16>,
    /// A call with fewer (`{minimum}`).
    pub too_few_parameters: Vec<TokenSpec>,
    /// A statement parameter that is not text.
    pub not_text: Vec<TokenSpec>,
}

/// Counted transaction descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionIds {
    /// The first transaction of a connection.
    pub first: u64,
    /// Added for each further one.
    pub step: u64,
}

/// Handles for prepared statements.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedConfig {
    /// Statements kept per connection (the oldest is forgotten beyond it).
    pub max_statements: usize,
    /// `sp_execute` with a handle nothing was prepared under (`{handle}`).
    pub unknown_handle: Vec<TokenSpec>,
    /// `sp_execute` with a handle that is not an integer. Empty: read as no handle at all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handle_not_int: Vec<TokenSpec>,
    /// A connection reset forgets the statements, and handles are numbered from the start
    /// again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dropped_on_reset: bool,
}

/// Bounds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Largest client packet, header included.
    pub max_packet_len: usize,
    /// The largest packet accepted is the current packet size (the initial one, then the
    /// negotiated one) instead of `max_packet_len`.
    #[serde(default)]
    pub packet_len_is_packet_size: bool,
    /// Largest reassembled client message.
    pub max_message_bytes: usize,
    /// Messages per connection.
    pub max_messages: u64,
    /// Bytes read per connection.
    pub max_input_bytes: u64,
    /// Calls per RPC request.
    pub max_rpc_calls: usize,
    /// Parameters per call.
    pub max_rpc_params: usize,
    /// Bytes per parameter value.
    pub max_value_bytes: usize,
    /// `ALL_HEADERS` entries.
    pub max_headers: usize,
    /// Feature extensions in a login record.
    pub max_features: usize,
    /// Characters of request text kept in events.
    pub max_event_text: usize,
    /// Bytes of the answer to one RPC request. Once past it, its further calls are recorded
    /// but not answered: a short request of many calls multiplies what is held.
    #[serde(default = "default_max_answer_bytes")]
    pub max_answer_bytes: usize,
    /// Longest time still spent reading from a client that can no longer be answered (a
    /// write failed or the transport broke): what it had sent is read and recorded. 0 reads
    /// nothing more.
    #[serde(default = "default_close_grace_ms")]
    pub close_grace_ms: u64,
    /// Most bytes read from a client that can no longer be answered.
    #[serde(default = "default_close_grace_bytes")]
    pub close_grace_bytes: u64,
    /// Login records recorded on a connection nothing more is said to; further ones are
    /// read and dropped.
    #[serde(default = "default_max_unheard_logins")]
    pub max_unheard_logins: u32,
}

fn default_close_grace_ms() -> u64 {
    2_000
}

fn default_close_grace_bytes() -> u64 {
    256 << 10
}

fn default_max_unheard_logins() -> u32 {
    32
}

fn default_max_answer_bytes() -> usize {
    16 << 20
}

/// Timeouts in seconds (0: none, except where noted).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    /// From connection to completed login (must be > 0).
    pub login_secs: u64,
    /// Between requests after login (0: no idle timeout).
    pub idle_secs: u64,
    /// Whole connection (must be > 0).
    pub session_secs: u64,
    /// A write to the client (must be > 0).
    pub write_secs: u64,
    /// A TLS handshake (must be > 0).
    pub tls_handshake_secs: u64,
}

/// Response delays.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pacing {
    /// Before the pre-login response.
    #[serde(default)]
    pub prelogin: DelaySpec,
    /// Before a successful login response.
    #[serde(default)]
    pub login: DelaySpec,
    /// Before a batch or RPC response.
    #[serde(default)]
    pub batch: DelaySpec,
    /// Before a miss response (added to `batch`).
    #[serde(default)]
    pub miss: DelaySpec,
}

fn check_specs(path: &str, specs: &[TokenSpec]) -> Result<(), PersonaError> {
    check(specs).map_err(|r| perr(path, r))
}

fn check_reaction(path: &str, r: &Reaction) -> Result<(), PersonaError> {
    if r.close && !r.then.is_continue() {
        return Err(perr(
            format!("{path}.then"),
            "a reaction that closes has no `then`",
        ));
    }
    check_specs(&format!("{path}.tokens"), &r.tokens)?;
    r.delay.check(&format!("{path}.delay"))
}

fn check_failure(path: &str, f: &Failure) -> Result<(), PersonaError> {
    check_specs(&format!("{path}.tokens"), &f.tokens)?;
    f.delay.check(&format!("{path}.delay"))
}

/// The optional blocks of the session configuration.
fn validate_session(s: &SessionConfig) -> Result<(), PersonaError> {
    if let Some(o) = &s.set_options {
        check_specs("session.set_options.unknown", &o.unknown)?;
        for specs in o.answers.values() {
            check_specs("session.set_options.answers", specs)?;
        }
        if o.known
            .iter()
            .chain(&o.isolation_levels)
            .chain(&o.switches)
            .chain(&o.counts)
            .any(|w| w.chars().any(|c| c.is_ascii_lowercase()))
        {
            return Err(perr("session.set_options", "words are upper case"));
        }
    }
    if let Some(t) = &s.batch_transaction_names {
        for (name, specs) in [
            ("too_long", &t.too_long),
            ("variable", &t.variable),
            ("save", &t.save),
            ("save_without_transaction", &t.save_without_transaction),
            ("rollback_savepoint", &t.rollback_savepoint),
            ("unknown_savepoint", &t.unknown_savepoint),
            (
                "rollback_name_without_transaction",
                &t.rollback_name_without_transaction,
            ),
        ] {
            check_specs(&format!("session.batch_transaction_names.{name}"), specs)?;
        }
        if t.max_savepoints == 0 || t.max_savepoints > 1024 {
            return Err(perr(
                "session.batch_transaction_names.max_savepoints",
                "outside 1..=1024",
            ));
        }
    }
    if s.set_language_any && s.set_language.is_none() {
        return Err(perr("session.set_language_any", "needs set_language"));
    }
    if let Some(r) = &s.rpc_statement
        && r.qualifiers
            .iter()
            .any(|q| !q.ends_with('.') || q.chars().any(|c| c.is_ascii_uppercase()))
    {
        return Err(perr(
            "session.rpc_statement.qualifiers",
            "lower case, ending in a dot",
        ));
    }
    if let Some(t) = &s.transaction_manager {
        for (name, specs) in [
            ("commit_without_transaction", &t.commit_without_transaction),
            (
                "rollback_without_transaction",
                &t.rollback_without_transaction,
            ),
            ("commit_and_begin.end", &t.commit_and_begin.end),
            ("commit_and_begin.begin", &t.commit_and_begin.begin),
            ("rollback_and_begin.end", &t.rollback_and_begin.end),
            ("rollback_and_begin.begin", &t.rollback_and_begin.begin),
            (
                "commit_without_and_begin.end",
                &t.commit_without_and_begin.end,
            ),
            (
                "commit_without_and_begin.begin",
                &t.commit_without_and_begin.begin,
            ),
            (
                "rollback_without_and_begin.end",
                &t.rollback_without_and_begin.end,
            ),
            (
                "rollback_without_and_begin.begin",
                &t.rollback_without_and_begin.begin,
            ),
            ("isolation_prefix", &t.isolation_prefix),
            ("invalid_isolation", &t.invalid_isolation),
            ("save", &t.save),
            ("save_without_transaction", &t.save_without_transaction),
            ("rollback_savepoint", &t.rollback_savepoint),
            ("unknown_savepoint", &t.unknown_savepoint),
            ("odd_name", &t.odd_name),
            ("name_too_long", &t.name_too_long),
        ] {
            check_specs(&format!("session.transaction_manager.{name}"), specs)?;
        }
        for specs in t.refused_isolation.values() {
            check_specs("session.transaction_manager.refused_isolation", specs)?;
        }
        check_reaction(
            "session.transaction_manager.short_request",
            &t.short_request,
        )?;
        if t.max_savepoints == 0 || t.max_savepoints > 1024 {
            return Err(perr(
                "session.transaction_manager.max_savepoints",
                "outside 1..=1024",
            ));
        }
        if t.max_name_bytes.is_some() && t.name_too_long.is_empty() {
            return Err(perr(
                "session.transaction_manager.max_name_bytes",
                "needs name_too_long",
            ));
        }
    }
    if let Some(e) = &s.error_in_transaction {
        check_specs("session.error_in_transaction.notice", &e.notice)?;
        if e.silent.iter().any(String::is_empty) {
            return Err(perr("session.error_in_transaction.silent", "empty text"));
        }
    }
    if let Some(r) = &s.reset_skip_transaction {
        check_specs("session.reset_skip_transaction.tokens", &r.tokens)?;
    }
    if let Some(r) = &s.rpc_statement {
        for (name, specs) in [
            ("success", &r.success),
            ("success_with_handle", &r.success_with_handle),
            ("too_few_parameters", &r.too_few_parameters),
            ("not_text", &r.not_text),
        ] {
            check_specs(&format!("session.rpc_statement.{name}"), specs)?;
        }
    }
    Ok(())
}

impl TdsPersona {
    /// Parses a YAML persona (enum variants as single-key maps) and validates it.
    pub fn from_yaml(text: &str) -> Result<Self, PersonaError> {
        let p: Self = crate::yaml::from_str(text).map_err(|e| perr("(document)", e.to_string()))?;
        p.validate()?;
        Ok(p)
    }

    /// Checks internal consistency.
    pub fn validate(&self) -> Result<(), PersonaError> {
        let f = &self.framing;
        if f.initial_packet_size < 512 || f.initial_packet_size > 32767 {
            return Err(perr("framing.initial_packet_size", "outside 512..=32767"));
        }
        if f.spid_min == 0 || f.spid_max < f.spid_min {
            return Err(perr("framing.spid_min", "empty or zero SPID range"));
        }

        let p = &self.prelogin;
        if p.max_options == 0 {
            return Err(perr("prelogin.max_options", "must be > 0"));
        }
        let mut enc = 0;
        for (i, item) in p.response.iter().enumerate() {
            if item.token == 0xFF {
                return Err(perr(
                    format!("prelogin.response[{i}]"),
                    "0xFF is the terminator",
                ));
            }
            if item.value == PreloginValue::Encryption {
                enc += 1;
            }
            if let PreloginValue::Random { len } = item.value
                && len > 1024
            {
                return Err(perr(
                    format!("prelogin.response[{i}]"),
                    "random value over 1024",
                ));
            }
        }
        if enc != 1 {
            return Err(perr(
                "prelogin.response",
                "exactly one `encryption` value required",
            ));
        }
        for (name, r) in [
            ("on_empty", &p.on_empty),
            ("on_empty_payload", &p.on_empty_payload),
            ("on_unterminated", &p.on_unterminated),
        ] {
            if let Some(r) = r {
                check_reaction(&format!("prelogin.{name}"), r)?;
            }
        }
        for (name, list) in [
            ("before_prelogin", &p.before_prelogin),
            ("before_login", &p.before_login),
        ] {
            for (i, t) in list.iter().enumerate() {
                check_reaction(&format!("prelogin.{name}[{i}].reaction"), &t.reaction)?;
            }
        }
        check_reaction("prelogin.on_malformed", &p.on_malformed)?;
        check_reaction("prelogin.on_repeat", &p.on_repeat)?;
        check_reaction("prelogin.legacy_login", &p.legacy_login)?;
        check_reaction("prelogin.unexpected", &p.unexpected)?;
        if let Some(r) = &p.without_prelogin {
            check_reaction("prelogin.without_prelogin", r)?;
        }

        let e = &self.encryption;
        for (path, mode, reply) in e
            .answers
            .iter()
            .map(|a| ("encryption.answers", a.mode, a.reply))
            .chain([("encryption.otherwise", e.otherwise.mode, e.otherwise.reply)])
            .chain(e.missing.map(|m| ("encryption.missing", m.mode, m.reply)))
        {
            if !reply && mode != EncMode::Close {
                return Err(perr(path, "reply: false needs mode: close"));
            }
        }

        let mut seen = std::collections::BTreeSet::new();
        for a in &self.encryption.answers {
            if !seen.insert(a.client) {
                return Err(perr(
                    "encryption.answers",
                    format!("duplicate client value {}", a.client),
                ));
            }
        }

        let t = &self.tls;
        if t.handshake_packet_size < 512 || t.handshake_packet_size > 32767 {
            return Err(perr("tls.handshake_packet_size", "outside 512..=32767"));
        }
        check_reaction("tls.strict_violation", &t.strict_violation)?;

        let l = &self.login;
        for (name, r) in [
            ("malformed_short", &self.login.malformed_short),
            ("malformed_empty", &self.login.malformed_empty),
        ] {
            if let Some(r) = r {
                check_reaction(&format!("login.{name}"), r)?;
            }
        }
        check_reaction("login.malformed", &l.malformed)?;
        if let Some(r) = &l.embedded_nul {
            check_reaction("login.embedded_nul", r)?;
        }
        if l.versions.is_empty() {
            return Err(perr("login.versions", "at least one rule"));
        }
        if l.login_ack.prog_version.0.len() != 4 {
            return Err(perr("login.login_ack.prog_version", "exactly 4 bytes"));
        }
        if l.login_ack.prog_name.encode_utf16().count() > 255 {
            return Err(perr("login.login_ack.prog_name", "over 255 characters"));
        }
        check_specs("login.success", &l.success)?;
        if !l.success.contains(&TokenSpec::LoginAck) {
            return Err(perr("login.success", "must contain login_ack"));
        }
        if l.find_database(&l.default_database).is_none() {
            return Err(perr("login.default_database", "not in login.databases"));
        }
        let ps = &l.packet_size;
        if ps.min < 512 || ps.max > 32767 || ps.min > ps.max {
            return Err(perr("login.packet_size", "range must lie in 512..=32767"));
        }
        if ps.multiple_of == 0 || ps.multiple_of > ps.min {
            return Err(perr("login.packet_size.multiple_of", "outside 1..=min"));
        }
        if ps.zero_means < ps.min || ps.zero_means > ps.max {
            return Err(perr("login.packet_size.zero_means", "outside min..=max"));
        }
        let fl = &l.failures;
        for (name, fail) in [
            ("unknown_user", &fl.unknown_user),
            ("wrong_password", &fl.wrong_password),
            ("empty_user", &fl.empty_user),
            ("integrated_rejected", &fl.integrated_rejected),
            ("integrated_unavailable", &fl.integrated_unavailable),
            ("fedauth_rejected", &fl.fedauth_rejected),
            ("fedauth_unavailable", &fl.fedauth_unavailable),
            ("unknown_database", &fl.unknown_database),
            ("unsupported_version", &fl.unsupported_version),
            ("bad_packet_size", &fl.bad_packet_size),
        ] {
            check_failure(&format!("login.failures.{name}"), fail)?;
        }
        for (name, fail) in [
            ("empty_password", &fl.empty_password),
            ("password_change", &fl.password_change),
        ] {
            if let Some(f) = fail {
                check_failure(&format!("login.failures.{name}"), f)?;
            }
        }
        if let Some(lo) = &l.lockout {
            if lo.threshold == 0 || lo.window_secs == 0 {
                return Err(perr("login.lockout", "threshold and window must be > 0"));
            }
            check_failure("login.lockout.failure", &lo.failure)?;
        }
        if l.sspi.enabled && l.sspi.max_legs == 0 {
            return Err(perr("login.sspi.max_legs", "must be > 0"));
        }
        if let Some(fa) = &l.fedauth {
            check_specs("login.fedauth.info_response", &fa.info_response)?;
        }

        let s = &self.session;
        for (name, specs) in [
            ("use_database", &s.use_database),
            ("use_unknown_database", &s.use_unknown_database),
            ("set_batch", &s.set_batch),
            ("begin_transaction", &s.begin_transaction),
            ("commit_transaction", &s.commit_transaction),
            ("rollback_transaction", &s.rollback_transaction),
            ("tm_begin", &s.tm_begin),
            ("tm_commit", &s.tm_commit),
            ("tm_rollback", &s.tm_rollback),
            ("attention", &s.attention),
            ("reset_ack", &s.reset_ack),
            ("miss", &s.miss),
        ] {
            check_specs(&format!("session.{name}"), specs)?;
        }
        for (name, specs) in [
            ("set_batch_more", &s.set_batch_more),
            ("set_language", &s.set_language),
            ("commit_without_transaction", &s.commit_without_transaction),
            (
                "rollback_without_transaction",
                &s.rollback_without_transaction,
            ),
            ("tm_begin_isolation", &s.tm_begin_isolation),
            ("rpc_miss", &s.rpc_miss),
            ("tm_save", &s.tm_save),
            ("tm_unknown", &s.tm_unknown),
            ("batch_odd_length", &s.batch_odd_length),
            ("rpc_unknown_type", &s.rpc_unknown_type),
            ("unknown_proc_id", &s.unknown_proc_id),
        ] {
            if let Some(specs) = specs {
                check_specs(&format!("session.{name}"), specs)?;
            }
        }
        for specs in s.proc_id_answers.values() {
            check_specs("session.proc_id_answers", specs)?;
        }
        if let Some(ids) = s.transaction_ids
            && (ids.first == 0 || ids.step == 0)
        {
            return Err(perr("session.transaction_ids", "first and step start at 1"));
        }
        if let Some(pc) = &s.prepared {
            if pc.max_statements == 0 || pc.max_statements > 4096 {
                return Err(perr("session.prepared.max_statements", "outside 1..=4096"));
            }
            check_specs("session.prepared.unknown_handle", &pc.unknown_handle)?;
            check_specs("session.prepared.handle_not_int", &pc.handle_not_int)?;
        }
        check_reaction("session.malformed", &s.malformed)?;
        check_reaction("session.unexpected", &s.unexpected)?;
        validate_session(s)?;
        if let Some(f) = &l.field_limit {
            if f.max_chars == 0 {
                return Err(perr("login.field_limit.max_chars", "must be > 0"));
            }
            check_reaction("login.field_limit.reaction", &f.reaction)?;
        }

        let lim = &self.limits;
        if lim.max_packet_len < 512 || lim.max_packet_len > 65535 {
            return Err(perr("limits.max_packet_len", "outside 512..=65535"));
        }
        if lim.max_message_bytes == 0
            || lim.max_messages == 0
            || lim.max_input_bytes == 0
            || lim.max_rpc_calls == 0
            || lim.max_rpc_params == 0
            || lim.max_value_bytes == 0
            || lim.max_headers == 0
        {
            return Err(perr("limits", "every limit must be > 0"));
        }
        if lim.close_grace_ms > 60_000 {
            return Err(perr("limits.close_grace_ms", "must be at most 60000"));
        }
        if lim.close_grace_bytes > 1 << 24 {
            return Err(perr("limits.close_grace_bytes", "must be at most 16 MiB"));
        }
        let to = &self.timeouts;
        if to.login_secs == 0
            || to.session_secs == 0
            || to.write_secs == 0
            || to.tls_handshake_secs == 0
        {
            return Err(perr(
                "timeouts",
                "login, session, write and TLS timeouts must be > 0",
            ));
        }
        let pc = &self.pacing;
        pc.prelogin.check("pacing.prelogin")?;
        pc.login.check("pacing.login")?;
        pc.batch.check("pacing.batch")?;
        pc.miss.check("pacing.miss")?;

        if let Some(m) = &self.mars {
            if m.window == 0 {
                return Err(perr("mars.window", "must be > 0"));
            }
            if m.max_sessions == 0 || m.max_sessions > 1024 {
                return Err(perr("mars.max_sessions", "outside 1..=1024"));
            }
            if m.max_backlog == 0 {
                return Err(perr("mars.max_backlog", "must be > 0"));
            }
        }
        if let Some(b) = &self.bulk_load {
            check_specs("bulk_load.response", &b.response)?;
            if let Some(m) = &b.malformed {
                check_specs("bulk_load.malformed", m)?;
            }
        }
        Ok(())
    }
}
