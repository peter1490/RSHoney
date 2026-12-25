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
    /// Error and notice messages by key (see [`REQUIRED_ERRORS`] and [`OPTIONAL_ERRORS`]).
    pub errors: BTreeMap<String, ErrorSpec>,
    /// Roles with the superuser attribute (for [`Setting::non_superuser_error`]).
    #[serde(default)]
    pub superusers: Vec<String>,
    /// Databases that exist but refuse connections: name → error key, sent after
    /// `AuthenticationOk` (`template0`).
    #[serde(default)]
    pub database_errors: BTreeMap<String, String>,
    /// Names with a dot that are not settings (`rshlab.x`) are accepted as custom settings by
    /// `SET` and the startup packet (otherwise: `setting_unknown`).
    #[serde(default)]
    pub custom_settings: bool,
    /// The settings `SET name TO a, b` gives a list of values to. Every other one refuses a
    /// second value with `too_many_values_error`.
    #[serde(default)]
    pub list_settings: Vec<String>,
    /// Error key of a list given to a setting not in `list_settings` (`{name}`). `None`: no
    /// check.
    #[serde(default)]
    pub too_many_values_error: Option<String>,
    /// SQL cursors (`DECLARE`, `FETCH`, `MOVE`, `CLOSE`) kept by the engine. `None`: those
    /// statements go to the responder like any other.
    #[serde(default)]
    pub cursors: Option<CursorConfig>,
    /// Settings that follow `SET ROLE` and `SET SESSION AUTHORIZATION`.
    #[serde(default)]
    pub roles: RoleConfig,
    /// Transaction characteristics, and what a read-only transaction or a block refuses.
    #[serde(default)]
    pub transactions: Option<crate::txmodes::TransactionConfig>,
    /// The server's connection limit, enforced by the engine over every connection served
    /// with this persona. `None`: admission is the handler's alone.
    #[serde(default)]
    pub connection_slots: Option<ConnectionSlots>,
    #[serde(skip)]
    pub(crate) slots: crate::slots::SlotCounter,
}

/// Connection slots. The numbers are the persona's own `max_connections` and
/// `superuser_reserved_connections` settings, so `SHOW` and the refusals agree. A slot is
/// taken by the startup packet of a connection that is not a replication one (those have
/// their own pool) and held until the connection ends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionSlots {
    /// Error key sent before authentication when every slot is held.
    pub full_error: String,
    /// Error key sent after authentication to a role that is not a superuser when only the
    /// reserved slots are free.
    pub reserved_error: String,
}

/// SQL cursors. The engine asks the responder for the cursor's query at `DECLARE`, keeps the
/// rows it gets, and answers `FETCH`, `MOVE` and `CLOSE` from them. Error variables: `name`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CursorConfig {
    /// Tag of `DECLARE`.
    pub declare_tag: String,
    /// Tag of `FETCH`, followed by a space and the row count.
    pub fetch_tag: String,
    /// Tag of `MOVE`, followed by a space and the row count.
    pub move_tag: String,
    /// Tag of `CLOSE name`.
    pub close_tag: String,
    /// Tag of `CLOSE ALL`.
    pub close_all_tag: String,
    /// A cursor declared with neither `SCROLL` nor `NO SCROLL` may move backwards, when its
    /// query is one a plain scan answers.
    #[serde(default)]
    pub scroll_by_default: bool,
    /// Views (`schema.name`) whose plan cannot be read backwards: a cursor over one, unsorted
    /// and without `SCROLL`, only goes forward.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forward_only_views: Vec<String>,
    /// Error key: the cursor does not exist.
    pub missing_error: String,
    /// Error key: `CLOSE` of a cursor that does not exist. `None`: `missing_error`.
    #[serde(default)]
    pub close_missing_error: Option<String>,
    /// Error key: a cursor of that name exists already.
    pub exists_error: String,
    /// Error key: a cursor without `WITH HOLD` declared outside a transaction block (`None`:
    /// allowed, closed at the end of the statement's implicit transaction).
    #[serde(default)]
    pub no_transaction_error: Option<String>,
    /// Error key: a backward move on a cursor that cannot scroll.
    pub no_scroll_error: String,
    /// Error key: a move that would restart a cursor that cannot scroll (`ABSOLUTE` to a row
    /// near the start, `ABSOLUTE 0`). `None`: `no_scroll_error`.
    #[serde(default)]
    pub rewind_error: Option<String>,
    /// Error key: the declared statement returns no rows (`None`: the `DECLARE` is a miss).
    #[serde(default)]
    pub not_query_error: Option<String>,
    /// Most cursors open at once (further `DECLARE`s fail with `too_many_prepared`).
    #[serde(default = "default_max_cursors")]
    pub max_cursors: usize,
    /// `UPDATE` / `DELETE … WHERE CURRENT OF`, answered for superusers (`None`: from the
    /// responder, like any statement).
    #[serde(default)]
    pub current_of: Option<CurrentOfConfig>,
    /// The `pg_cursors` view (`None`: from the responder).
    #[serde(default)]
    pub view: Option<CursorView>,
}

/// Positioned updates and deletes. Error variables: `name` (cursor), `table`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentOfConfig {
    /// Tag of an `UPDATE` of the current row.
    pub update_tag: String,
    /// Tag of a `DELETE` of the current row.
    pub delete_tag: String,
    /// Tag of an `UPDATE` of a row the transaction has deleted. `None`: `update_tag`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gone_update_tag: Option<String>,
    /// Tag of a `DELETE` of a row the transaction has deleted. `None`: `delete_tag`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gone_delete_tag: Option<String>,
    /// Error key: no cursor of that name.
    pub missing_error: String,
    /// Error key: the cursor is before the first or after the last row.
    pub not_positioned_error: String,
    /// Error key: the cursor's query is not a plain scan of the table.
    pub not_updatable_error: String,
    /// Columns a query may be sorted by and stay updatable (indexed ones), by table.
    #[serde(default)]
    pub indexed: BTreeMap<String, Vec<String>>,
    /// The user tables, with their columns. A statement that names another relation (not in a
    /// system schema) or another column is refused with the errors below, before the cursor is
    /// looked at. Empty: no check.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub relations: BTreeMap<String, Vec<String>>,
    /// Error key of an unknown relation named without a schema (`{name}`, `{position}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_relation_error: Option<String>,
    /// Error key of an unknown relation named with a schema (`{name}`, `{position}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_qualified_relation_error: Option<String>,
    /// Error key of an unknown column (`{name}`, `{table}`, `{position}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_column_error: Option<String>,
    /// Error key of a cursor held over from a finished transaction (`{name}`). `None`: such a
    /// cursor is treated like any other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_error: Option<String>,
}

/// The columns of the `pg_cursors` view: `name`, `statement`, `is_holdable`, `is_binary`,
/// `is_scrollable` and `creation_time`, as the product describes them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CursorView {
    /// OID of the view.
    pub table_oid: u32,
    /// Columns in attribute order.
    pub columns: Vec<ViewColumn>,
    /// `creation_time` as text (a `time` format description).
    pub time_format: String,
}

/// One column of a view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewColumn {
    /// Column name.
    pub name: String,
    /// Type OID.
    pub type_oid: u32,
    /// Type size.
    pub type_size: i16,
}

fn default_max_cursors() -> usize {
    64
}

/// Settings that report the session and current roles. Without them a role switch is still
/// tracked (`SessionState::current_user`, `session_user`) and drives exchange conditions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleConfig {
    /// Setting that holds the role chosen by `SET ROLE` (`role`).
    #[serde(default)]
    pub role_setting: Option<String>,
    /// Its value when no role is set (`none`).
    #[serde(default)]
    pub no_role_value: String,
    /// Setting that holds the session user (`session_authorization`).
    #[serde(default)]
    pub session_setting: Option<String>,
    /// Settings recomputed for the new current role from their `per_user` entry (or
    /// `value`) after a switch (`is_superuser`).
    #[serde(default)]
    pub follow_role: Vec<String>,
    /// The engine answers `SET ROLE`, `SET SESSION AUTHORIZATION` and their `RESET` itself.
    /// `None`: they are answered by the responder, which only records the change.
    #[serde(default)]
    pub switching: Option<RoleSwitching>,
}

/// The roles that exist and who may become which of them. A superuser (see
/// [`PgPersona::superusers`]) may `SET ROLE` to any of them; other roles only to themselves and
/// those listed for them in `members`. Only the authenticated user's own superuser attribute
/// lets it change the session authorization. Error variables: `name`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleSwitching {
    /// Roles that exist.
    pub roles: Vec<String>,
    /// Roles each role is a member of (may `SET ROLE` to).
    #[serde(default)]
    pub members: BTreeMap<String, Vec<String>>,
    /// Error key: the role does not exist.
    pub unknown_error: String,
    /// Error key: `SET ROLE` refused.
    pub set_role_denied_error: String,
    /// Error key: `SET SESSION AUTHORIZATION` refused.
    pub authorization_denied_error: String,
    /// Command tag of `SET`.
    pub set_tag: String,
    /// Command tag of `RESET`.
    pub reset_tag: String,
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
    /// Send `ParameterStatus` after a `SET` that leaves a reported value unchanged (servers
    /// that only report changes: `false`).
    #[serde(default = "yes")]
    pub report_unchanged_settings: bool,
    /// Row count in the command tag of an `Execute` that finishes a suspended portal.
    #[serde(default)]
    pub resumed_portal_tag: ResumedPortalTag,
    /// `NegotiateProtocolVersion` carries the whole version number (`3 << 16 | minor`), as
    /// PostgreSQL sends it; `false`: the minor number alone.
    #[serde(default)]
    pub negotiate_full_version: bool,
}

fn yes() -> bool {
    true
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Row count in the tag of the `Execute` that completes a portal suspended earlier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResumedPortalTag {
    /// The recorded tag, unchanged (all rows of the result).
    #[default]
    Total,
    /// The number of rows sent by that last `Execute` replaces the tag's final number.
    LastBatch,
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
    /// Values of the `replication` startup option (`None`: the option only selects nothing).
    #[serde(default)]
    pub replication: Option<ReplicationConfig>,
}

/// Values of the `replication` startup option. `physical` and `off` values are compared
/// ignoring case, `logical` values exactly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationConfig {
    /// Values that ask for a physical replication connection. Such a connection only
    /// matches authentication rules with `replication: true`.
    pub physical: Vec<String>,
    /// Values that ask for a logical replication connection (matched like a normal one).
    #[serde(default)]
    pub logical: Vec<String>,
    /// Values that ask for a normal connection.
    #[serde(default)]
    pub off: Vec<String>,
    /// Error key for any other value (`name`, `value`), sent before authentication.
    pub invalid_error: String,
    /// Error key for a statement the responder cannot answer on a physical replication
    /// connection (`None`: `miss`, as on other connections).
    #[serde(default)]
    pub physical_sql_error: Option<String>,
    /// First words of the commands a physical replication connection runs (any case). Other
    /// statements are never offered to the responder, so they get `physical_sql_error`.
    /// Empty: every statement is offered to it, and only misses get that error.
    #[serde(default)]
    pub commands: Vec<String>,
    /// Error key for an extended-protocol message (`Parse`, `Bind`…) on a replication
    /// connection (`None`: handled as on other connections).
    #[serde(default)]
    pub extended_query_error: Option<String>,
    /// Error key for a fast-path function call on a replication connection (`None`:
    /// handled as on other connections).
    #[serde(default)]
    pub function_call_error: Option<String>,
    /// Error key sent after authentication to a role that may not replicate (`None`: any
    /// role that an authentication rule admits may).
    #[serde(default)]
    pub role_denied_error: Option<String>,
    /// Roles with the replication attribute (used with `role_denied_error`; superusers always
    /// have it).
    #[serde(default)]
    pub roles: Vec<String>,
    /// Values settings start with on a physical connection, which has no database
    /// (name → value).
    #[serde(default)]
    pub physical_settings: BTreeMap<String, String>,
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
    /// Secret length by negotiated protocol minor version: the entry with the largest minor
    /// not above the negotiated one applies; below every entry, `secret_len`.
    #[serde(default)]
    pub secret_len_by_minor: BTreeMap<u16, usize>,
}

impl BackendKeyRule {
    /// Secret length for a session on protocol 3.`minor`.
    pub fn secret_len_for(&self, minor: u16) -> usize {
        self.secret_len_by_minor
            .range(..=minor)
            .next_back()
            .map(|(_, l)| *l)
            .unwrap_or(self.secret_len)
    }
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
    /// A second `SSLRequest` (or `GSSENCRequest`) after the first one was answered is treated
    /// like a request on an encrypted connection (otherwise it is answered again).
    #[serde(default)]
    pub refuse_repeated_requests: bool,
    /// Answer to `GSSENCRequest`.
    #[serde(default)]
    pub gssenc: GssEncConfig,
}

/// Answer to `GSSENCRequest`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GssEncAnswer {
    /// `N`.
    #[default]
    Refuse,
    /// `G` (a server built with GSSAPI). The engine has no GSSAPI acceptor: it reads the
    /// client's first token frame (4-byte length, then the token) and closes without a word,
    /// as a server without a usable keytab does.
    Accept,
}

/// `GSSENCRequest` handling.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GssEncConfig {
    /// Answer.
    #[serde(default)]
    pub answer: GssEncAnswer,
    /// Largest token length accepted after `G`; a zero or larger length closes at once.
    #[serde(default)]
    pub max_token_bytes: u32,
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
    /// GSSAPI (`AuthenticationGSS`): the client's tokens are captured; NTLM and SPNEGO tokens
    /// go through the handler's token exchange when [`GssAuthConfig::exchange`] allows it.
    Gss,
    /// SSPI (`AuthenticationSSPI`), handled like [`Method::Gss`].
    Sspi,
    /// SASL OAUTHBEARER (RFC 7628): the client's bearer token is captured and the policy
    /// decides. Needs [`AuthConfig::oauth`].
    Oauth,
}

/// GSSAPI and SSPI authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GssAuthConfig {
    /// Run NTLM and SPNEGO tokens through [`crate::PgHandler::token_exchange`] when the
    /// handler offers one (the exchange then decides); otherwise the first token is captured
    /// and the policy decides on it alone.
    #[serde(default = "yes")]
    pub exchange: bool,
    /// Most client tokens in one authentication (the next one fails it).
    #[serde(default = "default_gss_tokens")]
    pub max_tokens: usize,
    /// Largest token message, length word included (`None`: `limits.auth_message_max`).
    #[serde(default)]
    pub max_token_bytes: Option<u32>,
}

impl Default for GssAuthConfig {
    fn default() -> Self {
        Self {
            exchange: true,
            max_tokens: default_gss_tokens(),
            max_token_bytes: None,
        }
    }
}

fn default_gss_tokens() -> usize {
    4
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
    /// The rule matches physical replication connections only (see
    /// [`StartupConfig::replication`]); other rules never match them.
    #[serde(default)]
    pub replication: bool,
}

/// Authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// Rules in order. No match: `no_hba_entry` (or `no_hba_entry_tls` on TLS).
    pub rules: Vec<AuthRule>,
    /// SCRAM parameters.
    pub scram: ScramConfig,
    /// GSSAPI and SSPI parameters.
    #[serde(default)]
    pub gss: GssAuthConfig,
    /// OAUTHBEARER parameters (required by a rule with [`Method::Oauth`]).
    #[serde(default)]
    pub oauth: Option<OauthConfig>,
}

/// OAUTHBEARER.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OauthConfig {
    /// The error result (RFC 7628 section 3.2.2), sent to a client that has no token yet or
    /// whose token is refused: the JSON document with the discovery URL and scope. A
    /// template, so its own braces are written `{{` and `}}`. The failure that follows is
    /// the error `oauth_auth_failed` (or `auth_failed`).
    pub error_result: Template,
    /// Largest token message, length word included (`None`: `limits.auth_message_max`).
    #[serde(default)]
    pub max_token_bytes: Option<u32>,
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
    /// Prepare the honey password with SASLprep (RFC 4013) before deriving the SCRAM keys, as
    /// RFC 5802 asks; a password SASLprep refuses is used as is.
    #[serde(default)]
    pub saslprep: bool,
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
    /// Initial value for particular users (user → template), instead of `value`.
    #[serde(default)]
    pub per_user: BTreeMap<String, Template>,
    /// Error key `SET` fails with (before `read_only`). It also rejects the startup option
    /// unless `startup_allowed`.
    #[serde(default)]
    pub set_error: Option<String>,
    /// The startup packet may set the parameter even though `SET` cannot.
    #[serde(default)]
    pub startup_allowed: bool,
    /// Error key for `SET` or a startup option by a role not in the persona's `superusers`.
    #[serde(default)]
    pub non_superuser_error: Option<String>,
    /// Error key for `SHOW` of this setting by a role not in the persona's `superusers`
    /// (`None`: every role may examine it). `SHOW ALL` comes from the recorded exchanges.
    #[serde(default)]
    pub show_error: Option<String>,
    /// Keyword grammar of the value: canonical spelling and invalid values.
    #[serde(default)]
    pub keywords: Option<KeywordValue>,
    /// Type, range and accepted names of the value (checked when `keywords` is `None`).
    #[serde(default)]
    pub check: Option<crate::guc::ValueCheck>,
}

/// A value made of keywords, each filling one slot (`DateStyle`: style, order), or a single
/// keyword (enumerations). Keywords are compared ignoring case.
///
/// Errors use the variables `name` (canonical setting name), `value` (as given) and `word`.
/// Startup options use the key prefixed with `startup_` when the persona defines it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeywordValue {
    /// Number of slots in the canonical value.
    pub slots: usize,
    /// Text between slots in the canonical value (`", "`).
    #[serde(default)]
    pub join: String,
    /// Character separating keywords in a given value (`None`: the whole value is one
    /// keyword).
    #[serde(default)]
    pub split: Option<char>,
    /// Keywords.
    pub words: BTreeMap<String, KeywordSlot>,
    /// Error key for an unknown keyword.
    pub invalid_error: String,
    /// Error key for a list that does not split (empty element, inner blank).
    #[serde(default)]
    pub syntax_error: Option<String>,
    /// Error key for two different keywords for one slot.
    #[serde(default)]
    pub conflict_error: Option<String>,
}

/// What one keyword sets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeywordSlot {
    /// Slot index.
    pub slot: usize,
    /// Canonical text of the slot.
    pub text: String,
    /// Other slots set by this keyword unless the value names them (slot → text).
    #[serde(default)]
    pub implies: BTreeMap<usize, String>,
}

/// Why a keyword value is rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeywordError {
    /// Unknown keyword.
    Invalid(String),
    /// The list does not split.
    Syntax,
    /// Two keywords for one slot.
    Conflict,
}

impl KeywordValue {
    /// Canonical form of `value`, given the current canonical value.
    pub fn canonical(&self, value: &str, current: &str) -> Result<String, KeywordError> {
        let elements: Vec<&str> = match self.split {
            // An empty list sets nothing, and its names may be quoted.
            Some(_) if value.trim().is_empty() => Vec::new(),
            Some(c) => value
                .split(c)
                .map(str::trim)
                .map(|e| {
                    let inner = e.strip_prefix('"').and_then(|e| e.strip_suffix('"'));
                    inner.filter(|e| !e.contains('"')).unwrap_or(e)
                })
                .collect(),
            None => vec![value.trim()],
        };
        let mut explicit: BTreeMap<usize, &str> = BTreeMap::new();
        let mut implied: BTreeMap<usize, &str> = BTreeMap::new();
        for e in &elements {
            if self.split.is_some() && (e.is_empty() || e.contains(char::is_whitespace)) {
                return Err(KeywordError::Syntax);
            }
            let Some(w) = self.words.get(&e.to_ascii_lowercase()) else {
                return Err(KeywordError::Invalid((*e).to_owned()));
            };
            if w.slot >= self.slots {
                return Err(KeywordError::Invalid((*e).to_owned()));
            }
            if let Some(prev) = explicit.insert(w.slot, w.text.as_str())
                && prev != w.text
            {
                return Err(KeywordError::Conflict);
            }
            for (s, t) in &w.implies {
                implied.entry(*s).or_insert(t.as_str());
            }
        }
        let cur: Vec<&str> = if self.join.is_empty() {
            vec![current]
        } else {
            current.split(self.join.as_str()).collect()
        };
        let mut out = Vec::with_capacity(self.slots);
        for i in 0..self.slots {
            let v = explicit
                .get(&i)
                .or_else(|| implied.get(&i))
                .copied()
                .or_else(|| cur.get(i).copied())
                .unwrap_or_default();
            out.push(v);
        }
        Ok(out.join(&self.join))
    }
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
    /// Authentication message (`p`) over `auth_message_max` (`None`: `oversized`).
    #[serde(default)]
    pub auth_oversized: Option<LimitAction>,
    /// Largest message the engine buffers; larger ones are treated as over the product limit.
    pub engine_message_max: u32,
    /// A message within the product limit but over `engine_message_max` is read and discarded
    /// (memory stays bounded; `max_input_bytes` still applies), then the connection is closed
    /// without a word. The client sees the server wait for the rest of the message, as the
    /// product does. `false`: such a message is refused at once like an over-limit one.
    #[serde(default)]
    pub engine_drain: bool,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<(String, Template)>,
    /// Exact message bytes (hex, type byte included) instead of `fields`, for old protocol
    /// formats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_hex: Option<String>,
    /// The connection closes after this message when it is sent during a query.
    #[serde(default, skip_serializing_if = "is_false")]
    pub fatal: bool,
    /// Pre-3.0 error format instead of `fields`: `E`, this text, a NUL (sent to clients that
    /// asked for protocol 1 or 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy: Option<Template>,
}

impl ErrorSpec {
    pub(crate) fn check(
        &self,
        path: &str,
        known: &dyn Fn(&str) -> bool,
    ) -> Result<(), PersonaError> {
        let forms = usize::from(!self.fields.is_empty())
            + usize::from(self.raw_hex.is_some())
            + usize::from(self.legacy.is_some());
        if forms != 1 {
            return Err(perr(
                path,
                "exactly one of `fields`, `raw_hex` and `legacy` is required",
            ));
        }
        if let Some(t) = &self.legacy {
            t.check(known)
                .map_err(|e| perr(format!("{path}.legacy"), e.to_string()))?;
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

/// Error keys the engine uses when the persona defines them, with the key it falls back to
/// otherwise (`None`: nothing is sent, or the behaviour described).
pub const OPTIONAL_ERRORS: &[(&str, &str)] = &[
    ("setting_value", "miss"),
    ("setting_value_real", "miss"),
    ("setting_value_check", "miss"),
    ("setting_value_bool", "miss"),
    ("setting_value_enum", "miss (`hint`)"),
    ("setting_value_memory_unit", "miss"),
    ("setting_value_time_unit", "miss"),
    ("setting_value_overflow", "miss"),
    ("setting_range", "miss (`value`, `min`, `max`)"),
    ("setting_range_real", "miss (`value`, `min`, `max`)"),
    ("setting_one_argument", "miss"),
    ("commit_chain_outside_block", "miss"),
    ("rollback_chain_outside_block", "miss"),
    // What the parser refuses before anything runs (absent: not reported).
    ("lex_unterminated_string", "not reported"),
    ("lex_unterminated_identifier", "not reported"),
    ("lex_unterminated_comment", "not reported"),
    ("lex_unterminated_dollar", "not reported"),
    ("lex_unterminated_hex", "not reported"),
    ("lex_unterminated_bit", "not reported"),
    ("lex_zero_length_identifier", "not reported"),
    ("lex_trailing_junk", "not reported"),
    ("lex_trailing_junk_parameter", "not reported"),
    ("lex_invalid_hex", "not reported"),
    ("lex_invalid_octal", "not reported"),
    ("lex_invalid_binary", "not reported"),
    ("lex_invalid_unicode_escape", "not reported"),
    ("lex_invalid_surrogate", "not reported"),
    ("lex_invalid_byte", "not reported"),
    ("oauth_auth_failed", "auth_failed"),
    (
        "unsupported_protocol_legacy",
        "unsupported_protocol (protocol 1 or 2)",
    ),
    ("no_hba_entry_tls", "no_hba_entry"),
    (
        "no_hba_entry_replication",
        "no_hba_entry (physical replication)",
    ),
    ("no_hba_entry_replication_tls", "no_hba_entry_replication"),
    ("sasl_unexpected_message", "protocol_violation (`type`)"),
    ("password_unexpected_message", "protocol_violation (`type`)"),
    ("scram_malformed", "protocol_violation"),
    ("scram_authzid", "scram_malformed"),
    ("scram_channel_binding_negotiation", "scram_malformed"),
    ("scram_channel_binding_mismatch", "scram_malformed"),
    ("scram_nonce_mismatch", "scram_malformed"),
    ("setting_unknown_show", "setting_unknown (`SHOW`)"),
    (
        "startup_<key>",
        "<key> (a startup option rejected with <key>)",
    ),
    ("portal_missing_execute", "portal_missing (`Execute`)"),
    ("multiple_commands_in_prepared", "miss"),
    ("syntax_error", "miss"),
    ("syntax_error_end", "miss"),
    ("copy_protocol_violation", "copy_fail"),
    ("invalid_startup_layout", "protocol_violation"),
    ("invalid_startup_packet", "protocol_violation"),
    ("invalid_message_format", "protocol_violation"),
    ("insufficient_data", "invalid_message_format"),
    ("invalid_string", "invalid_message_format"),
    ("too_many_prepared", "protocol_violation"),
    ("portal_exists", "protocol_violation"),
    ("shutdown", "silent close"),
    ("query_canceled", "none: cancel requests are not acted upon"),
    (
        "set_local_no_transaction",
        "nothing: the notice of `SET LOCAL` outside a block",
    ),
    ("gss_auth_failed", "auth_failed (GSSAPI)"),
    ("sspi_auth_failed", "auth_failed (SSPI)"),
    (
        "gss_unexpected_message",
        "password_unexpected_message (GSSAPI, SSPI)",
    ),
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
    "token",
    "word",
    "table",
    "line",
    "flag",
    "current_user",
    "session_user",
    "position",
    "command",
    "min",
    "max",
    "hint",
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
        if let Some(r) = &s.replication {
            need("startup.replication.invalid_error", &r.invalid_error)?;
            for (field, k) in [
                ("physical_sql_error", &r.physical_sql_error),
                ("extended_query_error", &r.extended_query_error),
                ("function_call_error", &r.function_call_error),
                ("role_denied_error", &r.role_denied_error),
            ] {
                if let Some(k) = k {
                    need(&format!("startup.replication.{field}"), k)?;
                }
            }
        }
        if let Some(k) = &self.too_many_values_error {
            need("too_many_values_error", k)?;
        }
        if let Some(c) = &self.cursors {
            for (field, k) in [
                ("missing_error", Some(&c.missing_error)),
                ("exists_error", Some(&c.exists_error)),
                ("no_scroll_error", Some(&c.no_scroll_error)),
                ("no_transaction_error", c.no_transaction_error.as_ref()),
                ("not_query_error", c.not_query_error.as_ref()),
                ("rewind_error", c.rewind_error.as_ref()),
                ("close_missing_error", c.close_missing_error.as_ref()),
            ] {
                if let Some(k) = k {
                    need(&format!("cursors.{field}"), k)?;
                }
            }
            if c.max_cursors == 0 {
                return Err(perr("cursors.max_cursors", "must be positive"));
            }
            if let Some(u) = &c.current_of {
                for (field, k) in [
                    ("missing_error", &u.missing_error),
                    ("not_positioned_error", &u.not_positioned_error),
                    ("not_updatable_error", &u.not_updatable_error),
                ] {
                    need(&format!("cursors.current_of.{field}"), k)?;
                }
                for (field, k) in [
                    ("no_relation_error", &u.no_relation_error),
                    (
                        "no_qualified_relation_error",
                        &u.no_qualified_relation_error,
                    ),
                    ("no_column_error", &u.no_column_error),
                    ("held_error", &u.held_error),
                ] {
                    if let Some(k) = k {
                        need(&format!("cursors.current_of.{field}"), k)?;
                    }
                }
            }
            if let Some(v) = &c.view {
                check_time_format(&v.time_format)
                    .map_err(|r| perr("cursors.view.time_format", r))?;
            }
        }
        if let Some(t) = &self.transactions {
            for (field, k) in [
                ("isolation_after_query", Some(&t.isolation_after_query)),
                ("read_write_after_query", Some(&t.read_write_after_query)),
                ("deferrable_after_query", Some(&t.deferrable_after_query)),
                ("no_block_notice", t.no_block_notice.as_ref()),
                ("read_only_error", t.read_only_error.as_ref()),
                ("in_block_error", t.in_block_error.as_ref()),
            ] {
                if let Some(k) = k {
                    need(&format!("transactions.{field}"), k)?;
                }
            }
        }
        if let Some(c) = &self.connection_slots {
            need("connection_slots.full_error", &c.full_error)?;
            need("connection_slots.reserved_error", &c.reserved_error)?;
            if self.setting("max_connections").is_none() {
                return Err(perr(
                    "connection_slots",
                    "setting `max_connections` is not defined",
                ));
            }
        }
        for s in &self.settings {
            if let Some(k) = s.check.as_ref().and_then(|c| c.error.as_ref()) {
                need(&format!("settings.{}.check.error", s.name), k)?;
            }
        }
        for (path, name) in [
            ("roles.role_setting", self.roles.role_setting.as_ref()),
            ("roles.session_setting", self.roles.session_setting.as_ref()),
        ] {
            if let Some(n) = name
                && self.setting(n).is_none()
            {
                return Err(perr(path, format!("setting `{n}` is not defined")));
            }
        }
        for n in &self.roles.follow_role {
            if self.setting(n).is_none() {
                return Err(perr(
                    "roles.follow_role",
                    format!("setting `{n}` is not defined"),
                ));
            }
        }
        if let Some(r) = &self.roles.switching {
            need("roles.switching.unknown_error", &r.unknown_error)?;
            need(
                "roles.switching.set_role_denied_error",
                &r.set_role_denied_error,
            )?;
            need(
                "roles.switching.authorization_denied_error",
                &r.authorization_denied_error,
            )?;
            if r.roles.is_empty() {
                return Err(perr(
                    "roles.switching.roles",
                    "at least one role is required",
                ));
            }
        }
        if self.auth.gss.max_tokens == 0 || self.auth.gss.max_tokens > 64 {
            return Err(perr("auth.gss.max_tokens", "must be in 1..=64"));
        }
        if self.auth.gss.max_token_bytes.is_some_and(|m| m < 5) {
            return Err(perr("auth.gss.max_token_bytes", "must be at least 5"));
        }
        for (m, l) in &bk.secret_len_by_minor {
            if *l == 0 || *l > 256 {
                return Err(perr(
                    format!("startup.backend_key.secret_len_by_minor.{m}"),
                    "secret length not in 1..=256",
                ));
            }
        }
        if self.tls.gssenc.answer == GssEncAnswer::Accept && self.tls.gssenc.max_token_bytes == 0 {
            return Err(perr(
                "tls.gssenc.max_token_bytes",
                "must be positive when the request is accepted",
            ));
        }
        for (db, k) in &self.database_errors {
            need(&format!("database_errors.{db}"), k)?;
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
        match &self.auth.oauth {
            Some(o) => o
                .error_result
                .check(&known_placeholder)
                .map_err(|r| perr("auth.oauth.error_result", r.to_string()))?,
            None if self.auth.rules.iter().any(|r| r.method == Method::Oauth) => {
                return Err(perr("auth.oauth", "required by a rule with method `oauth`"));
            }
            None => {}
        }
        for (i, st) in self.settings.iter().enumerate() {
            let p = format!("settings[{i}]");
            st.value
                .check(&known_placeholder)
                .map_err(|r| perr(&p, r.to_string()))?;
            for (u, v) in &st.per_user {
                v.check(&known_placeholder)
                    .map_err(|r| perr(format!("{p}.per_user.{u}"), r.to_string()))?;
            }
            for (field, k) in [
                ("set_error", &st.set_error),
                ("non_superuser_error", &st.non_superuser_error),
                ("show_error", &st.show_error),
            ] {
                if let Some(k) = k {
                    need(&format!("{p}.{field}"), k)?;
                }
            }
            if let Some(kw) = &st.keywords {
                need(&format!("{p}.keywords.invalid_error"), &kw.invalid_error)?;
                for k in [&kw.syntax_error, &kw.conflict_error].into_iter().flatten() {
                    need(&format!("{p}.keywords"), k)?;
                }
                if kw.slots == 0 || kw.words.values().any(|w| w.slot >= kw.slots) {
                    return Err(perr(
                        format!("{p}.keywords"),
                        "slots must be positive and every keyword slot below it",
                    ));
                }
            }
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
        if let Some(a) = &l.auth_oversized {
            action("limits.auth_oversized", a)?;
        }
        if l.max_fields == 0 || l.max_statements == 0 || l.max_tokens == 0 || l.max_event_bytes == 0
        {
            return Err(perr("limits", "counts must be positive"));
        }
        if l.close_grace_ms > 60_000 {
            return Err(perr("limits.close_grace_ms", "must be at most 60000"));
        }
        if l.close_grace_bytes > 1 << 24 {
            return Err(perr("limits.close_grace_bytes", "must be at most 16 MiB"));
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
