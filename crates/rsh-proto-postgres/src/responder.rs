//! Query answering without a database.
//!
//! The engine asks a [`QueryResponder`] for every statement. [`RecordedResponder`] answers from
//! a descriptor of recorded exchanges ([`Exchanges`]); anything it cannot answer exactly is an
//! [`Answer::Miss`], which the engine reports as a `miss` event (so another component can route
//! the session to a twin) and answers with the persona's miss behaviour. [`FallbackResponder`]
//! chains two responders, for example recorded exchanges in front of a twin adapter.
//!
//! # Descriptor format (`rsh-pg-exchanges/1`)
//!
//! ```yaml
//! # UNVERIFIED — not captured from a reference system
//! format: rsh-pg-exchanges/1
//! default_param_type: 25          # ParameterDescription OID for $n with no recorded type
//! max_rows: 10000                 # validation bound on rows per result
//! session:                        # generic SET / RESET / SHOW / transaction statements
//!   set_tag: SET
//!   reset_tag: RESET
//!   show: { type_oid: 25, type_size: -1, type_modifier: -1, tag: SHOW }
//!   transactions:
//!     - { words: [begin], kind: begin, tag: BEGIN }
//!     - { words: [commit], kind: commit, tag: COMMIT }
//!   commit_in_failed_tag: ROLLBACK
//!   begin_in_block_notice: { fields: [[S, WARNING], [C, "25001"], [M, "…"]] }
//!   no_transaction_notice:  { fields: [[S, WARNING], [C, "25P01"], [M, "…"]] }
//! exchanges:
//!   - id: version
//!     match: { normalized: "select version()" }  # exact | normalized | normalized_literals
//!                                                 # | prefix | pattern
//!     when: { transaction: [idle, in_block] }     # optional conditions
//!     param_types: []                             # for Describe on the extended path
//!     results:                                    # one entry per result set
//!       - columns: [{ name: version, type_oid: 25, type_size: -1 }]
//!         rows: [[{ template: "Example {fact.version}" }]]
//!         tag: "SELECT 1"
//! functions:                                      # fast-path FunctionCall by OID
//!   - { oid: 1299, result: { template: "{now:[year]}" } }
//! ```
//!
//! Row values are `null`, a plain string (literal text), `{hex: …}` (literal bytes),
//! `{template: …}` (substituted text) or `{text: …, binary_hex: …}` (explicit text and binary
//! forms). Substitutions available to templates: `{conn.pid}`, `{conn.peer_ip}`,
//! `{conn.peer_port}`, `{session.user}`, `{session.database}`, `{setting.<name>}`,
//! `{fact.<name>}`, `{now:<time format>}`, `{now_unix}`, `{match.<n>}` (pattern captures),
//! `{param.<n>}` (bound parameter text), and in tags `{rows}`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rsh_base::{BoxFuture, ConnInfo};
use serde::{Deserialize, Serialize};

use crate::classify::StatementClass;
use crate::codec::FieldDesc;
use crate::matcher::{MatchIndex, MatchRule, StatementForms};
use crate::persona::ErrorSpec;
use crate::serverfiles::{self, Arg, FileAnswer, FileFunction, ServerFiles};
use crate::sqltok::{Dialect, Token, TokenKind};
use crate::template::{Template, render_time};
use crate::txmodes;

/// Transaction status as reported in `ReadyForQuery`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxStatus {
    /// `I`.
    #[default]
    Idle,
    /// `T`.
    InBlock,
    /// `E`.
    Failed,
}

impl TxStatus {
    /// The `ReadyForQuery` status byte.
    pub fn byte(self) -> u8 {
        match self {
            TxStatus::Idle => b'I',
            TxStatus::InBlock => b'T',
            TxStatus::Failed => b'E',
        }
    }
}

/// A prepared statement as the session sees it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedInfo {
    /// Query text (lossy UTF-8, truncated for telemetry).
    pub query: String,
    /// Parameter types as described to the client.
    pub param_types: Vec<u32>,
}

/// A portal as the session sees it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalInfo {
    /// Statement name it was bound from.
    pub statement: String,
    /// Bound parameter count.
    pub params: usize,
}

/// Session state visible to responders and reported with misses.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionState {
    /// Startup user name (truncated as the persona says).
    pub user: String,
    /// Database.
    pub database: String,
    /// Principal of an accepted login.
    pub principal: Option<String>,
    /// Settings by lower-case name: (canonical name, value).
    pub settings: BTreeMap<String, (String, String)>,
    /// Transaction status.
    pub transaction: TxStatus,
    /// Named prepared statements (the unnamed one is `""`).
    pub prepared: BTreeMap<String, PreparedInfo>,
    /// Portals (the unnamed one is `""`).
    pub portals: BTreeMap<String, PortalInfo>,
    /// Statements processed so far.
    pub statements: u64,
    /// Classes of earlier statements.
    pub history: BTreeSet<StatementClass>,
    /// Current role (`current_user`): the session user, or the role chosen by `SET ROLE`.
    /// Empty: [`SessionState::user`].
    #[serde(default)]
    pub current_user: String,
    /// Session user (`session_user`), changed by `SET SESSION AUTHORIZATION`. Empty:
    /// [`SessionState::user`].
    #[serde(default)]
    pub session_user: String,
    /// Role chosen by `SET ROLE` (`None`: none).
    #[serde(default)]
    pub role: Option<String>,
    /// Open SQL cursors by name.
    #[serde(default)]
    pub cursors: BTreeMap<String, CursorInfo>,
    /// Kind of connection.
    #[serde(default)]
    pub connection: ConnectionKind,
}

impl SessionState {
    /// Current value of a setting.
    pub fn setting(&self, name: &str) -> Option<&str> {
        self.settings
            .get(&name.to_ascii_lowercase())
            .map(|(_, v)| v.as_str())
    }

    /// The role privileges are checked against (`current_user`).
    pub fn effective_user(&self) -> &str {
        if self.current_user.is_empty() {
            &self.user
        } else {
            &self.current_user
        }
    }

    /// The session user (`session_user`).
    pub fn session_user_name(&self) -> &str {
        if self.session_user.is_empty() {
            &self.user
        } else {
            &self.session_user
        }
    }
}

/// What a connection was opened for (the `replication` startup option).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionKind {
    /// An ordinary connection.
    #[default]
    Normal,
    /// Physical replication (no database).
    Physical,
    /// Logical replication (a database, SQL and replication commands).
    Logical,
}

/// An open SQL cursor as the session sees it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorInfo {
    /// The declared query (truncated for telemetry).
    pub query: String,
    /// Rows the cursor holds.
    pub rows: usize,
    /// Position: 0 before the first row, `rows + 1` after the last.
    pub position: usize,
    /// Declared `BINARY`.
    pub binary: bool,
    /// May move backwards.
    pub scroll: bool,
    /// Declared `WITH HOLD`.
    pub hold: bool,
}

/// One statement, in the forms responders match against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    /// Text as received (trimmed, no terminating `;`), lossy UTF-8.
    pub raw: String,
    /// Normalised text.
    pub normalized: String,
    /// Normalised text with literals as `?`.
    pub normalized_literals: String,
    /// Tokens.
    pub tokens: Vec<Token>,
}

impl Statement {
    /// Highest `$n` parameter number used.
    pub fn param_count(&self) -> usize {
        self.tokens
            .iter()
            .filter(|t| t.kind == TokenKind::Param)
            .filter_map(|t| {
                t.value
                    .strip_prefix('$')
                    .and_then(|n| n.parse::<usize>().ok())
            })
            .max()
            .unwrap_or(0)
    }
}

/// Which protocol path carried the statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryPath {
    /// `Query` message.
    Simple,
    /// `Parse` (description only, no parameters yet).
    Parse,
    /// `Execute` of a portal.
    Execute,
}

/// Bound parameter values and their format codes.
pub type BoundParams<'a> = (&'a [Option<Vec<u8>>], &'a [i16]);

/// What a responder is asked.
pub struct QueryRequest<'a> {
    /// The connection.
    pub conn: &'a ConnInfo,
    /// Path.
    pub path: QueryPath,
    /// The statement (for a multi-statement simple query offered whole: the full text).
    pub statement: &'a Statement,
    /// The statement is a whole multi-statement query; answer only with an exact recording
    /// of the whole query, otherwise [`Answer::Miss`] (the engine then splits it).
    pub whole_query: bool,
    /// Bound parameters (`Execute` only): values and format codes.
    pub params: Option<BoundParams<'a>>,
    /// Session state.
    pub session: &'a SessionState,
    /// Persona facts.
    pub facts: &'a BTreeMap<String, String>,
    /// Wall-clock time.
    pub now: SystemTime,
    /// UTC offset for `{now:…}`, in minutes.
    pub utc_offset_minutes: i32,
    /// Backend process id.
    pub pid: u32,
}

/// An error a result carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorOut {
    /// Resolved fields, in wire order.
    Fields(Vec<(u8, String)>),
    /// A persona error by key, with template variables.
    Persona {
        /// Key in the persona's `errors`.
        key: String,
        /// Variables (`name`, `value`…).
        vars: Vec<(String, String)>,
    },
}

/// A cell value with the forms available.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Cell {
    /// SQL NULL.
    Null,
    /// Text form, and binary form when recorded.
    Value {
        /// Text-format bytes.
        text: Vec<u8>,
        /// Binary-format bytes, when recorded explicitly.
        binary: Option<Vec<u8>>,
    },
}

/// State changes a statement causes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Start a transaction block.
    Begin,
    /// End the block (commit).
    Commit,
    /// End the block (rollback).
    Rollback,
    /// Change a setting.
    Set {
        /// Name as written.
        name: String,
        /// New value (`None`: back to the initial value).
        value: Option<String>,
    },
    /// Change a setting until the end of the transaction block (`SET LOCAL`).
    SetLocal {
        /// Name as written.
        name: String,
        /// New value (`None`: back to the initial value).
        value: Option<String>,
    },
    /// Reset every setting.
    ResetAll,
    /// Open a cursor over these rows (produced by the engine for `DECLARE`).
    DeclareCursor {
        /// Cursor name.
        name: String,
        /// The declared query, for telemetry.
        query: String,
        /// Row description.
        columns: Vec<FieldDesc>,
        /// Rows.
        rows: Vec<Vec<Cell>>,
        /// Tag of the declared query (`SELECT 3`), for `Execute` on the cursor's portal.
        tag: Option<String>,
        /// `BINARY`.
        binary: bool,
        /// May move backwards.
        scroll: bool,
        /// `WITH HOLD`.
        hold: bool,
    },
    /// Move a cursor (0 before the first row, rows + 1 after the last).
    MoveCursor {
        /// Cursor name.
        name: String,
        /// New position.
        position: usize,
    },
    /// Close a cursor (`None`: all of them).
    CloseCursor {
        /// Cursor name.
        name: Option<String>,
    },
    /// `SET ROLE` (`None`: `NONE` or `RESET ROLE`).
    SetRole {
        /// The role.
        role: Option<String>,
        /// `SET LOCAL`: undone at the end of the transaction block.
        local: bool,
    },
    /// Send the result's notices after its row description instead of before it.
    NoticesAfterDescription,
    /// Transaction characteristics: the modes of `BEGIN` or `SET TRANSACTION` (of the
    /// current transaction), or of `SET SESSION CHARACTERISTICS` (`session`: the `default_`
    /// settings). The engine applies them when the persona has the settings.
    TransactionModes {
        /// Isolation level, as the setting shows it.
        isolation: Option<String>,
        /// `READ ONLY` (`true`) or `READ WRITE`.
        read_only: Option<bool>,
        /// `[NOT] DEFERRABLE`.
        deferrable: Option<bool>,
        /// `SET SESSION CHARACTERISTICS`.
        session: bool,
    },
    /// `AND CHAIN`: a new block with the characteristics of the one that ended.
    Chain,
    /// `SET SESSION AUTHORIZATION` (`None`: `DEFAULT` or `RESET`); also resets the role.
    SetSessionAuthorization {
        /// The session user.
        user: Option<String>,
        /// `SET LOCAL`: undone at the end of the transaction block.
        local: bool,
    },
}

/// A COPY sub-protocol the statement starts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyDirective {
    /// `CopyInResponse`; data is streamed to the upload sink.
    In {
        /// Overall format (0 text, 1 binary).
        format: u8,
        /// Per-column format codes.
        columns: Vec<i16>,
        /// Command tag prefix; the row count is appended (`COPY ` → `COPY 3`).
        tag_prefix: String,
    },
    /// `CopyOutResponse`, data messages, `CopyDone`.
    Out {
        /// Overall format.
        format: u8,
        /// Per-column format codes.
        columns: Vec<i16>,
        /// Data messages.
        data: Vec<Vec<u8>>,
        /// Command tag.
        tag: String,
    },
    /// `CopyBothResponse` (streaming replication): the data messages are sent, then client
    /// data is streamed to the upload sink until the client's `CopyDone`, answered with
    /// `CopyDone` and the tag.
    Both {
        /// Overall format.
        format: u8,
        /// Per-column format codes.
        columns: Vec<i16>,
        /// Data messages sent first.
        data: Vec<Vec<u8>>,
        /// Command tag after the closing `CopyDone` (`None`: none).
        tag: Option<String>,
    },
}

/// How a result ends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Completion {
    /// `CommandComplete` with this tag.
    Tag(String),
    /// `EmptyQueryResponse`.
    EmptyQuery,
    /// Nothing (the result ends with its error).
    None,
}

/// The answer to one statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementResult {
    /// What produced it (exchange id, `session:set`…).
    pub source: String,
    /// Notices sent first.
    pub notices: Vec<Vec<(u8, String)>>,
    /// Row description (`None`: the statement returns no rows).
    pub columns: Option<Vec<FieldDesc>>,
    /// Rows.
    pub rows: Vec<Vec<Cell>>,
    /// Completion.
    pub completion: Completion,
    /// Error sent after any rows.
    pub error: Option<ErrorOut>,
    /// State changes.
    pub effects: Vec<Effect>,
    /// Parameter types for `ParameterDescription` (`None`: derive from the statement).
    pub param_types: Option<Vec<u32>>,
    /// COPY sub-protocol.
    pub copy: Option<CopyDirective>,
}

/// A responder's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// One result per result set (usually one).
    Results(Vec<StatementResult>),
    /// No exact answer.
    Miss,
}

/// A fast-path function call.
pub struct FunctionRequest<'a> {
    /// The connection.
    pub conn: &'a ConnInfo,
    /// Function OID.
    pub oid: u32,
    /// Arguments.
    pub args: &'a [Option<Vec<u8>>],
    /// Session state.
    pub session: &'a SessionState,
    /// Persona facts.
    pub facts: &'a BTreeMap<String, String>,
    /// Wall-clock time.
    pub now: SystemTime,
    /// UTC offset for `{now:…}`.
    pub utc_offset_minutes: i32,
    /// Backend process id.
    pub pid: u32,
}

/// Answer to a function call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FunctionAnswer {
    /// The result value (`None`: NULL).
    Value(Option<Vec<u8>>),
    /// An error.
    Error(ErrorOut),
    /// No recorded answer.
    Miss,
}

/// Answers statements.
pub trait QueryResponder: Send + Sync + 'static {
    /// Answers one statement.
    fn respond<'a>(&'a self, req: &'a QueryRequest<'a>) -> BoxFuture<'a, Answer>;

    /// Answers a fast-path function call. Default: miss.
    fn function_call<'a>(&'a self, _req: &'a FunctionRequest<'a>) -> BoxFuture<'a, FunctionAnswer> {
        Box::pin(async { FunctionAnswer::Miss })
    }
}

/// Asks `primary`, then `secondary` on a miss.
pub struct FallbackResponder {
    primary: Arc<dyn QueryResponder>,
    secondary: Arc<dyn QueryResponder>,
}

impl FallbackResponder {
    /// Chains two responders.
    pub fn new(primary: Arc<dyn QueryResponder>, secondary: Arc<dyn QueryResponder>) -> Self {
        Self { primary, secondary }
    }
}

impl QueryResponder for FallbackResponder {
    fn respond<'a>(&'a self, req: &'a QueryRequest<'a>) -> BoxFuture<'a, Answer> {
        Box::pin(async move {
            match self.primary.respond(req).await {
                Answer::Miss => self.secondary.respond(req).await,
                a => a,
            }
        })
    }

    fn function_call<'a>(&'a self, req: &'a FunctionRequest<'a>) -> BoxFuture<'a, FunctionAnswer> {
        Box::pin(async move {
            match self.primary.function_call(req).await {
                FunctionAnswer::Miss => self.secondary.function_call(req).await,
                a => a,
            }
        })
    }
}

/// A responder that misses everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct MissResponder;

impl QueryResponder for MissResponder {
    fn respond<'a>(&'a self, _req: &'a QueryRequest<'a>) -> BoxFuture<'a, Answer> {
        Box::pin(async { Answer::Miss })
    }
}

// ---------------------------------------------------------------------------------------------
// Descriptor
// ---------------------------------------------------------------------------------------------

/// A recorded value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ValueSpec {
    /// Literal text.
    Text(String),
    /// Another form.
    Form(ValueForm),
}

/// Non-plain value forms.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ValueForm {
    /// Literal bytes.
    Hex(String),
    /// Substituted text.
    Template(Template),
    /// Explicit text and binary forms.
    #[serde(untagged)]
    Both {
        /// Text form.
        text: String,
        /// Binary form, hex.
        binary_hex: String,
    },
}

/// A recorded error: a persona key or inline fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ErrorRef {
    /// A persona error.
    Key {
        /// Key in the persona's `errors`.
        key: String,
        /// Template variables.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        vars: BTreeMap<String, Template>,
    },
    /// Inline fields.
    Inline(ErrorSpec),
}

/// A recorded effect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EffectSpec {
    /// Start a transaction block.
    Begin,
    /// Commit.
    Commit,
    /// Roll back.
    Rollback,
    /// Change settings.
    Set(BTreeMap<String, String>),
}

/// `COPY … FROM STDIN` recorded answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyInSpec {
    /// Overall format.
    #[serde(default)]
    pub format: u8,
    /// Per-column formats.
    pub columns: Vec<i16>,
    /// Tag prefix (`COPY `).
    pub tag_prefix: String,
}

/// `COPY … TO STDOUT` recorded answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyOutSpec {
    /// Overall format.
    #[serde(default)]
    pub format: u8,
    /// Per-column formats.
    pub columns: Vec<i16>,
    /// Data messages.
    pub data: Vec<ValueSpec>,
    /// Tag.
    pub tag: Template,
}

/// `COPY BOTH` (`START_REPLICATION`) recorded answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyBothSpec {
    /// Overall format.
    #[serde(default)]
    pub format: u8,
    /// Per-column formats.
    #[serde(default)]
    pub columns: Vec<i16>,
    /// Data messages sent after `CopyBothResponse`.
    #[serde(default)]
    pub data: Vec<ValueSpec>,
    /// Tag after the closing `CopyDone`.
    #[serde(default)]
    pub tag: Option<Template>,
}

/// One recorded result set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultSpec {
    /// Notices sent before the result.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<ErrorSpec>,
    /// The notices follow the row description (a warning raised while the rows are being
    /// produced, as `pg_terminate_backend` raises one).
    #[serde(default, skip_serializing_if = "is_false")]
    pub notices_after_description: bool,
    /// Row description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub columns: Option<Vec<FieldDesc>>,
    /// Rows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rows: Vec<Vec<Option<ValueSpec>>>,
    /// Command tag (`{rows}` is the row count). Absent with no error: `EmptyQueryResponse`
    /// when `empty_query`, otherwise nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<Template>,
    /// Answer with `EmptyQueryResponse`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub empty_query: bool,
    /// Error after the rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorRef>,
    /// State changes.
    #[serde(
        default,
        with = "serde_yaml_ng::with::singleton_map_recursive",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub effects: Vec<EffectSpec>,
    /// COPY FROM STDIN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_in: Option<CopyInSpec>,
    /// COPY TO STDOUT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_out: Option<CopyOutSpec>,
    /// COPY BOTH (`START_REPLICATION`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_both: Option<CopyBothSpec>,
}

/// Conditions on the session for an exchange to apply.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct When {
    /// Transaction states. Absent: idle and in a block (not in a failed block).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction: Option<Vec<TxStatus>>,
    /// Databases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<Vec<String>>,
    /// Users: the current role (`current_user`, the startup user until `SET ROLE` or `SET
    /// SESSION AUTHORIZATION` changes it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<Vec<String>>,
    /// Kinds of connection (absent: any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<Vec<ConnectionKind>>,
    /// Setting values (name → value).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub settings: BTreeMap<String, String>,
    /// Bound parameter texts, in order (`null` matches NULL); execution path only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Vec<Option<String>>>,
}

impl When {
    /// No condition at all.
    pub fn is_empty(&self) -> bool {
        *self == When::default()
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// One recorded exchange.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exchange {
    /// Identifier reported with answers.
    pub id: String,
    /// How the statement is matched.
    #[serde(rename = "match", with = "serde_yaml_ng::with::singleton_map")]
    pub rule: MatchRule,
    /// Conditions.
    #[serde(default, skip_serializing_if = "When::is_empty")]
    pub when: When,
    /// Parameter types for the extended path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param_types: Option<Vec<u32>>,
    /// Result sets.
    pub results: Vec<ResultSpec>,
}

/// Kind of a transaction statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxKind {
    /// Starts a block.
    Begin,
    /// Commits.
    Commit,
    /// Rolls back.
    Rollback,
}

/// A transaction statement recognised by its first words.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TxRule {
    /// Leading words, lower case.
    pub words: Vec<String>,
    /// Kind.
    pub kind: TxKind,
    /// Command tag.
    pub tag: String,
    /// Notice for a commit or rollback outside a block (`None`: the session's
    /// `no_transaction_notice`). PostgreSQL names a different function for each.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_transaction_notice: Option<ErrorSpec>,
}

/// `SHOW` result column.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShowSpec {
    /// Type OID.
    pub type_oid: u32,
    /// Type size.
    pub type_size: i16,
    /// Type modifier.
    #[serde(default = "minus_one")]
    pub type_modifier: i32,
    /// Command tag.
    pub tag: String,
    /// How the result column is named.
    #[serde(default)]
    pub column_name: ShowColumnName,
}

/// Name of the single column a `SHOW` returns.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShowColumnName {
    /// The setting's name as the persona spells it (`DateStyle`).
    #[default]
    Canonical,
    /// The setting's name in lower case (`datestyle`).
    Lowercase,
    /// The name as the client wrote it.
    AsWritten,
}

fn minus_one() -> i32 {
    -1
}

/// Generic session statements.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRules {
    /// Tag of `SET`.
    pub set_tag: String,
    /// Tag of `RESET`.
    pub reset_tag: String,
    /// `SHOW name`.
    pub show: ShowSpec,
    /// Transaction statements, tried in order.
    pub transactions: Vec<TxRule>,
    /// Tag of a commit in a failed block.
    pub commit_in_failed_tag: String,
    /// The product's reserved words. With them, `SET name = …` takes only what its grammar
    /// does: words that are not reserved, strings and signed numbers, separated by commas
    /// (guc-value-grammar). Empty: any words are taken.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reserved_words: Vec<String>,
    /// Notice for `BEGIN` inside a block.
    #[serde(default)]
    pub begin_in_block_notice: Option<ErrorSpec>,
    /// Notice for `COMMIT`/`ROLLBACK` outside a block.
    #[serde(default)]
    pub no_transaction_notice: Option<ErrorSpec>,
}

/// A recorded fast-path function result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionSpec {
    /// Function OID.
    pub oid: u32,
    /// Result (`null`: NULL).
    #[serde(default)]
    pub result: Option<ValueSpec>,
    /// Error instead of a result.
    #[serde(default)]
    pub error: Option<ErrorRef>,
}

/// The descriptor of recorded exchanges.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exchanges {
    /// Format identifier: `rsh-pg-exchanges/1`.
    pub format: String,
    /// Type OID described for parameters without a recorded type.
    pub default_param_type: u32,
    /// Bound on rows per result, checked at load.
    #[serde(default = "default_max_rows")]
    pub max_rows: usize,
    /// Generic session statements.
    pub session: SessionRules,
    /// Recorded exchanges.
    #[serde(default)]
    pub exchanges: Vec<Exchange>,
    /// Recorded function results.
    #[serde(default)]
    pub functions: Vec<FunctionSpec>,
    /// The server's files as superusers read and list them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_files: Option<ServerFiles>,
}

fn default_max_rows() -> usize {
    10_000
}

/// A descriptor that does not load.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid exchange descriptor at `{path}`: {reason}")]
pub struct DescriptorError {
    /// Where.
    pub path: String,
    /// What.
    pub reason: String,
}

fn derr(path: impl Into<String>, reason: impl Into<String>) -> DescriptorError {
    DescriptorError {
        path: path.into(),
        reason: reason.into(),
    }
}

const DESCRIPTOR_PLACEHOLDERS: &[&str] = &[
    "conn.pid",
    "conn.peer_ip",
    "conn.peer_port",
    "session.user",
    "session.database",
    "session.current_user",
    "session.session_user",
    "now",
    "now_unix",
    "rows",
];
const DESCRIPTOR_PREFIXES: &[&str] = &["setting.", "fact.", "match.", "param."];

fn known_descriptor_placeholder(n: &str) -> bool {
    DESCRIPTOR_PLACEHOLDERS.contains(&n)
        || DESCRIPTOR_PREFIXES.iter().any(|p| n.starts_with(p))
        || crate::persona::known_placeholder(n)
}

fn check_tpl(t: &Template, path: &str) -> Result<(), DescriptorError> {
    t.check(&known_descriptor_placeholder)
        .map_err(|e| derr(path, e.to_string()))?;
    for p in t.parts().map_err(|e| derr(path, e.to_string()))? {
        if let crate::template::Part::Var {
            name: "now",
            arg: Some(f),
            ..
        } = p
        {
            crate::template::check_time_format(f).map_err(|r| derr(path, r))?;
        }
    }
    Ok(())
}

fn check_value(v: &ValueSpec, path: &str) -> Result<(), DescriptorError> {
    match v {
        ValueSpec::Text(_) => Ok(()),
        ValueSpec::Form(ValueForm::Hex(h)) => hex::decode(h)
            .map(|_| ())
            .map_err(|_| derr(path, "not hex")),
        ValueSpec::Form(ValueForm::Template(t)) => check_tpl(t, path),
        ValueSpec::Form(ValueForm::Both { binary_hex, .. }) => hex::decode(binary_hex)
            .map(|_| ())
            .map_err(|_| derr(path, "binary_hex is not hex")),
    }
}

fn check_error(e: &ErrorRef, path: &str) -> Result<(), DescriptorError> {
    match e {
        ErrorRef::Key { vars, .. } => {
            for (k, v) in vars {
                check_tpl(v, &format!("{path}.vars.{k}"))?;
            }
            Ok(())
        }
        ErrorRef::Inline(spec) => spec
            .check(path, &known_descriptor_placeholder)
            .map_err(|e| derr(path, e.reason)),
    }
}

impl Exchanges {
    /// Checks the descriptor and builds a responder.
    pub fn compile(self) -> Result<RecordedResponder, DescriptorError> {
        if self.format != "rsh-pg-exchanges/1" {
            return Err(derr(
                "format",
                format!("unsupported format `{}`", self.format),
            ));
        }
        let mut ids = BTreeSet::new();
        for (i, x) in self.exchanges.iter().enumerate() {
            let p = format!("exchanges[{i}]");
            if !ids.insert(x.id.clone()) {
                return Err(derr(&p, format!("duplicate id `{}`", x.id)));
            }
            if x.results.is_empty() {
                return Err(derr(&p, "at least one result is required"));
            }
            for (j, r) in x.results.iter().enumerate() {
                let rp = format!("{p}.results[{j}]");
                if r.rows.len() > self.max_rows {
                    return Err(derr(&rp, "more rows than max_rows"));
                }
                if !r.rows.is_empty() && r.columns.is_none() {
                    return Err(derr(&rp, "rows without columns"));
                }
                if let Some(cols) = &r.columns {
                    if cols.len() > usize::from(u16::MAX) {
                        return Err(derr(&rp, "too many columns"));
                    }
                    for (k, row) in r.rows.iter().enumerate() {
                        if row.len() != cols.len() {
                            return Err(derr(
                                format!("{rp}.rows[{k}]"),
                                "cell count differs from column count",
                            ));
                        }
                        for (c, v) in row.iter().enumerate() {
                            if let Some(v) = v {
                                check_value(v, &format!("{rp}.rows[{k}][{c}]"))?;
                            }
                        }
                    }
                }
                if let Some(t) = &r.tag {
                    check_tpl(t, &format!("{rp}.tag"))?;
                }
                if let Some(e) = &r.error {
                    check_error(e, &format!("{rp}.error"))?;
                }
                for (k, n) in r.notices.iter().enumerate() {
                    n.check(&format!("{rp}.notices[{k}]"), &known_descriptor_placeholder)
                        .map_err(|e| derr(e.path, e.reason))?;
                }
                let copies = usize::from(r.copy_in.is_some())
                    + usize::from(r.copy_out.is_some())
                    + usize::from(r.copy_both.is_some());
                if r.tag.is_none() && !r.empty_query && r.error.is_none() && copies == 0 {
                    return Err(derr(
                        &rp,
                        "a result needs a tag, empty_query, an error or a copy",
                    ));
                }
                if copies > 1 {
                    return Err(derr(&rp, "copy_in, copy_out and copy_both are exclusive"));
                }
                if let Some(c) = &r.copy_both {
                    for (k, v) in c.data.iter().enumerate() {
                        check_value(v, &format!("{rp}.copy_both.data[{k}]"))?;
                    }
                    if let Some(t) = &c.tag {
                        check_tpl(t, &format!("{rp}.copy_both.tag"))?;
                    }
                }
                if let Some(c) = &r.copy_out {
                    for (k, v) in c.data.iter().enumerate() {
                        check_value(v, &format!("{rp}.copy_out.data[{k}]"))?;
                    }
                    check_tpl(&c.tag, &format!("{rp}.copy_out.tag"))?;
                }
            }
        }
        for (i, f) in self.functions.iter().enumerate() {
            if let Some(v) = &f.result {
                check_value(v, &format!("functions[{i}].result"))?;
            }
            if let Some(e) = &f.error {
                check_error(e, &format!("functions[{i}].error"))?;
            }
        }
        for (i, t) in self.session.transactions.iter().enumerate() {
            if t.words.is_empty() {
                return Err(derr(format!("session.transactions[{i}]"), "no words"));
            }
        }
        let index = MatchIndex::build(self.exchanges.iter().map(|x| &x.rule), &Dialect::POSTGRES)
            .map_err(|(i, r)| derr(format!("exchanges[{i}].match"), r))?;
        Ok(RecordedResponder {
            index,
            descriptor: self,
        })
    }
}

/// Answers from recorded exchanges.
#[derive(Debug)]
pub struct RecordedResponder {
    index: MatchIndex,
    descriptor: Exchanges,
}

struct Subst<'a> {
    req: &'a QueryRequest<'a>,
    captures: &'a [String],
    rows: usize,
}

/// Values every template can use: connection, session, persona facts, clock.
struct Common<'a> {
    conn: &'a ConnInfo,
    session: &'a SessionState,
    facts: &'a BTreeMap<String, String>,
    now: SystemTime,
    offset: i32,
    pid: u32,
}

impl Common<'_> {
    fn resolve(&self, name: &str, arg: Option<&str>) -> Option<String> {
        match name {
            "conn.pid" | "pid" => Some(self.pid.to_string()),
            "conn.peer_ip" | "host" => Some(self.conn.peer.ip().to_string()),
            "conn.peer_port" => Some(self.conn.peer.port().to_string()),
            "session.user" | "user" => Some(self.session.user.clone()),
            "session.database" | "database" => Some(self.session.database.clone()),
            "session.current_user" | "current_user" => {
                Some(self.session.effective_user().to_owned())
            }
            "session.session_user" | "session_user" => {
                Some(self.session.session_user_name().to_owned())
            }
            "now" => {
                let nanos = self
                    .now
                    .duration_since(UNIX_EPOCH)
                    .map(|d| i128::try_from(d.as_nanos()).unwrap_or(0))
                    .unwrap_or(0);
                render_time(nanos, arg?, self.offset)
            }
            "now_unix" => Some(
                self.now
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
                    .to_string(),
            ),
            _ => {
                if let Some(s) = name.strip_prefix("setting.") {
                    return self.session.setting(s).map(str::to_owned);
                }
                if let Some(f) = name.strip_prefix("fact.") {
                    return self.facts.get(f).cloned();
                }
                None
            }
        }
    }
}

impl Subst<'_> {
    fn render(&self, t: &Template) -> String {
        t.render(&|name, arg| {
            let r = self.req;
            if name == "rows" {
                return Some(self.rows.to_string());
            }
            if let Some(n) = name.strip_prefix("match.") {
                let i: usize = n.parse().ok()?;
                return self.captures.get(i.checked_sub(1)?).cloned();
            }
            if let Some(n) = name.strip_prefix("param.") {
                let i: usize = n.parse().ok()?;
                let (vals, _) = r.params?;
                let v = vals.get(i.checked_sub(1)?)?.as_ref()?;
                return Some(String::from_utf8_lossy(v).into_owned());
            }
            Common {
                conn: r.conn,
                session: r.session,
                facts: r.facts,
                now: r.now,
                offset: r.utc_offset_minutes,
                pid: r.pid,
            }
            .resolve(name, arg)
        })
    }

    fn cell(&self, v: &Option<ValueSpec>) -> Cell {
        match v {
            None => Cell::Null,
            Some(ValueSpec::Text(s)) => Cell::Value {
                text: s.as_bytes().to_vec(),
                binary: None,
            },
            Some(ValueSpec::Form(ValueForm::Hex(h))) => Cell::Value {
                text: hex::decode(h).unwrap_or_default(),
                binary: None,
            },
            Some(ValueSpec::Form(ValueForm::Template(t))) => Cell::Value {
                text: self.render(t).into_bytes(),
                binary: None,
            },
            Some(ValueSpec::Form(ValueForm::Both { text, binary_hex })) => Cell::Value {
                text: text.as_bytes().to_vec(),
                binary: hex::decode(binary_hex).ok(),
            },
        }
    }

    fn fields(&self, spec: &ErrorSpec) -> Vec<(u8, String)> {
        spec.fields
            .iter()
            .map(|(c, v)| {
                (
                    c.as_bytes().first().copied().unwrap_or(b'M'),
                    self.render(v),
                )
            })
            .collect()
    }

    fn error(&self, e: &ErrorRef) -> ErrorOut {
        match e {
            ErrorRef::Key { key, vars } => ErrorOut::Persona {
                key: key.clone(),
                vars: vars
                    .iter()
                    .map(|(k, v)| (k.clone(), self.render(v)))
                    .collect(),
            },
            ErrorRef::Inline(spec) => ErrorOut::Fields(self.fields(spec)),
        }
    }
}

fn when_holds(w: &When, req: &QueryRequest<'_>) -> bool {
    let s = req.session;
    let tx_ok = match &w.transaction {
        Some(v) => v.contains(&s.transaction),
        None => s.transaction != TxStatus::Failed,
    };
    if !tx_ok {
        return false;
    }
    if let Some(dbs) = &w.database
        && !dbs.contains(&s.database)
    {
        return false;
    }
    if let Some(us) = &w.user
        && !us.iter().any(|u| u == s.effective_user())
    {
        return false;
    }
    if let Some(kinds) = &w.connection
        && !kinds.contains(&s.connection)
    {
        return false;
    }
    for (k, v) in &w.settings {
        if s.setting(k) != Some(v.as_str()) {
            return false;
        }
    }
    if let Some(ps) = &w.params {
        let Some((vals, _)) = req.params else {
            // Parse time: parameters are not known yet; the description still applies.
            return req.path == QueryPath::Parse;
        };
        if ps.len() != vals.len() {
            return false;
        }
        for (want, got) in ps.iter().zip(vals.iter()) {
            match (want, got) {
                (None, None) => {}
                (Some(w), Some(g)) if w.as_bytes() == g.as_slice() => {}
                _ => return false,
            }
        }
    }
    true
}

/// The value bound to `$n`, read as the type `oid` (NULL is not answered).
fn bound(params: Option<BoundParams<'_>>, n: usize, oid: u32) -> Option<Arg> {
    let (values, formats) = params?;
    let i = n.checked_sub(1)?;
    let value = values.get(i)?.as_deref()?;
    let format = match formats.len() {
        0 => 0,
        1 => *formats.first()?,
        _ => *formats.get(i)?,
    };
    if format == 1 {
        return Some(match oid {
            16 => Arg::Bool(*value.first()? != 0),
            20 => Arg::Integer(i64::from_be_bytes(value.try_into().ok()?)),
            26 => Arg::Integer(u32::from_be_bytes(value.try_into().ok()?).into()),
            _ => Arg::Text(std::str::from_utf8(value).ok()?.to_owned()),
        });
    }
    let text = std::str::from_utf8(value).ok()?;
    Some(match oid {
        16 => Arg::Bool(match text.trim().to_ascii_lowercase().as_str() {
            "t" | "true" | "on" | "1" | "yes" => true,
            "f" | "false" | "off" | "0" | "no" => false,
            _ => return None,
        }),
        20 | 26 => Arg::Integer(text.trim().parse().ok()?),
        _ => Arg::Text(text.to_owned()),
    })
}

fn simple_result(source: &str) -> StatementResult {
    StatementResult {
        source: source.to_owned(),
        notices: Vec::new(),
        columns: None,
        rows: Vec::new(),
        completion: Completion::None,
        error: None,
        effects: Vec::new(),
        param_types: Some(Vec::new()),
        copy: None,
    }
}

fn mode_effect(m: txmodes::Modes, session: bool) -> Effect {
    Effect::TransactionModes {
        isolation: m.isolation.map(str::to_owned),
        read_only: m.read_only,
        deferrable: m.deferrable,
        session,
    }
}

/// The persona's syntax error at a token of the statement.
fn syntax_error(req: &QueryRequest<'_>, at: txmodes::ModeError) -> StatementResult {
    let mut r = simple_result("session:syntax_error");
    let st = req.statement;
    r.error = Some(ErrorOut::Persona {
        key: match at {
            txmodes::ModeError::At(_) => "syntax_error",
            txmodes::ModeError::End => "syntax_error_end",
        }
        .into(),
        vars: txmodes::syntax_vars(&st.raw, &st.tokens, at),
    });
    r
}

/// The index of the first token that the value list of `SET name = …` cannot have there;
/// the length when it stops short.
fn off_grammar(toks: &[Token], reserved: &[String]) -> Option<usize> {
    let number = |i: usize| {
        toks.get(i)
            .is_some_and(|t| matches!(t.kind, TokenKind::Number | TokenKind::Hex))
    };
    let mut i = 0;
    while let Some(t) = toks.get(i) {
        if t.is_punct("-") || t.is_punct("+") {
            i += 1;
            if !number(i) {
                return Some(i);
            }
        } else {
            match t.kind {
                TokenKind::Word => {
                    let allowed = ["true", "false", "on"].iter().any(|w| t.is_word(w));
                    if !allowed && reserved.iter().any(|w| t.is_word(w)) {
                        return Some(i);
                    }
                }
                TokenKind::QuotedIdent | TokenKind::String | TokenKind::Number | TokenKind::Hex => {
                }
                _ => return Some(i),
            }
        }
        i += 1;
        if toks.get(i).is_some_and(|t| !t.is_punct(",")) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Value of a `SET` statement from its tokens after `TO`/`=`.
fn set_value(toks: &[Token]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut signed = false;
    for (i, t) in toks.iter().enumerate() {
        if t.is_punct(",") {
            parts.push(std::mem::take(&mut cur));
            continue;
        }
        // A sign belongs to the number behind it, and `+` is not written back.
        let number = toks.get(i + 1).is_some_and(|n| n.kind == TokenKind::Number);
        if cur.is_empty() && number && (t.is_punct("-") || t.is_punct("+")) {
            if t.is_punct("-") {
                cur.push('-');
            }
            signed = true;
            continue;
        }
        if !cur.is_empty() && !signed {
            cur.push(' ');
        }
        signed = false;
        // Strings and quoted names by their content; words keep their case as written.
        cur.push_str(&t.value);
    }
    parts.push(cur);
    parts.join(", ")
}

impl RecordedResponder {
    /// Validates and compiles a descriptor (from YAML, JSON or code).
    pub fn new(descriptor: Exchanges) -> Result<Self, DescriptorError> {
        descriptor.compile()
    }

    /// Loads a descriptor from YAML.
    pub fn from_yaml(text: &str) -> Result<Self, DescriptorError> {
        let d: Exchanges = serde_yaml_ng::from_str(text).map_err(|e| derr("", e.to_string()))?;
        d.compile()
    }

    /// The descriptor.
    pub fn descriptor(&self) -> &Exchanges {
        &self.descriptor
    }

    fn results_for(
        &self,
        x: &Exchange,
        captures: &[String],
        req: &QueryRequest<'_>,
    ) -> Vec<StatementResult> {
        let mut out = Vec::with_capacity(x.results.len());
        for r in &x.results {
            let s = Subst {
                req,
                captures,
                rows: r.rows.len(),
            };
            let rows: Vec<Vec<Cell>> = r
                .rows
                .iter()
                .map(|row| row.iter().map(|v| s.cell(v)).collect())
                .collect();
            let completion = match (&r.tag, r.empty_query) {
                (Some(t), _) => Completion::Tag(s.render(t)),
                (None, true) => Completion::EmptyQuery,
                (None, false) => Completion::None,
            };
            let data_of = |list: &[ValueSpec]| -> Vec<Vec<u8>> {
                list.iter()
                    .map(|v| match s.cell(&Some(v.clone())) {
                        Cell::Value { text, .. } => text,
                        Cell::Null => Vec::new(),
                    })
                    .collect()
            };
            let copy = if let Some(c) = &r.copy_in {
                Some(CopyDirective::In {
                    format: c.format,
                    columns: c.columns.clone(),
                    tag_prefix: c.tag_prefix.clone(),
                })
            } else if let Some(c) = &r.copy_both {
                Some(CopyDirective::Both {
                    format: c.format,
                    columns: c.columns.clone(),
                    data: data_of(&c.data),
                    tag: c.tag.as_ref().map(|t| s.render(t)),
                })
            } else {
                r.copy_out.as_ref().map(|c| CopyDirective::Out {
                    format: c.format,
                    columns: c.columns.clone(),
                    data: data_of(&c.data),
                    tag: s.render(&c.tag),
                })
            };
            let mut effects = Vec::new();
            if r.notices_after_description {
                effects.push(Effect::NoticesAfterDescription);
            }
            for e in &r.effects {
                match e {
                    EffectSpec::Begin => effects.push(Effect::Begin),
                    EffectSpec::Commit => effects.push(Effect::Commit),
                    EffectSpec::Rollback => effects.push(Effect::Rollback),
                    EffectSpec::Set(m) => {
                        for (k, v) in m {
                            effects.push(Effect::Set {
                                name: k.clone(),
                                value: Some(v.clone()),
                            });
                        }
                    }
                }
            }
            out.push(StatementResult {
                source: x.id.clone(),
                notices: r.notices.iter().map(|n| s.fields(n)).collect(),
                columns: r.columns.clone(),
                rows,
                completion,
                error: r.error.as_ref().map(|e| s.error(e)),
                effects,
                param_types: x.param_types.clone().or_else(|| {
                    Some(vec![
                        self.descriptor.default_param_type;
                        req.statement.param_count()
                    ])
                }),
                copy,
            });
        }
        out
    }

    /// `SET TRANSACTION …` and `SET SESSION CHARACTERISTICS AS TRANSACTION …`.
    fn set_modes(&self, req: &QueryRequest<'_>) -> Option<StatementResult> {
        let toks = &req.statement.tokens;
        let word = |i: usize, w: &str| toks.get(i).is_some_and(|t| t.is_word(w));
        let (from, session) = if word(1, "transaction") {
            // `SET TRANSACTION SNAPSHOT` is not modelled.
            if word(2, "snapshot") {
                return None;
            }
            (2, false)
        } else if word(1, "session")
            && word(2, "characteristics")
            && word(3, "as")
            && word(4, "transaction")
        {
            (5, true)
        } else {
            return None;
        };
        match txmodes::parse_modes(toks, from, true) {
            Ok(m) => {
                let mut r = simple_result("session:set");
                r.effects.push(mode_effect(m, session));
                r.completion = Completion::Tag(self.descriptor.session.set_tag.clone());
                Some(r)
            }
            Err(at) => Some(syntax_error(req, at)),
        }
    }

    /// A superuser's call of a file function, as far as `server_files` decides it.
    fn server_file(&self, req: &QueryRequest<'_>) -> Option<StatementResult> {
        let files = self.descriptor.server_files.as_ref()?;
        if req.whole_query
            || req.session.transaction == TxStatus::Failed
            || req.session.setting("is_superuser") != Some("on")
        {
            return None;
        }
        let mut call = serverfiles::parse_call(&req.statement.tokens)?;
        let column = files.columns.get(&call.function)?;
        let mut r = simple_result("session:server_files");
        // Parameter types by position, as `ParameterDescription` names them.
        let mut types = Vec::new();
        let signature: &[u32] = match (call.function, call.args.len()) {
            (FileFunction::PgLsDir, _) => &[25, 16, 16],
            (FileFunction::LoImport, _) => &[25, 26],
            (_, 2) => &[25, 16],
            _ => &[25, 20, 20, 16],
        };
        for (arg, oid) in call.args.iter().zip(signature) {
            if let Arg::Param(n) = arg {
                if !(1..=signature.len()).contains(n) {
                    return None;
                }
                types.resize(types.len().max(*n), self.descriptor.default_param_type);
                *types.get_mut(n.checked_sub(1)?)? = *oid;
            }
        }
        r.param_types = Some(types);
        r.columns = Some(vec![FieldDesc {
            name: call.column.clone(),
            table_oid: 0,
            column: 0,
            type_oid: column.type_oid,
            type_size: column.type_size,
            type_modifier: -1,
            format: 0,
        }]);
        if req.path == QueryPath::Parse {
            return Some(r);
        }
        for (arg, oid) in call.args.iter_mut().zip(signature) {
            if let Arg::Param(n) = arg {
                *arg = bound(req.params, *n, *oid)?;
            }
        }
        let base = req.session.setting(&files.base_setting)?;
        let escape = req.session.setting("bytea_output") == Some("escape");
        match files.answer(&call, base, escape)? {
            FileAnswer::Rows(rows) => {
                r.completion = Completion::Tag(format!("{}{}", files.tag_prefix, rows.len()));
                r.rows = rows
                    .into_iter()
                    .map(|row| {
                        vec![match row {
                            Some((text, binary)) => Cell::Value { text, binary },
                            None => Cell::Null,
                        }]
                    })
                    .collect();
            }
            FileAnswer::Error(fields) => r.error = Some(ErrorOut::Fields(fields)),
        }
        Some(r)
    }

    /// What stands behind `SHOW` or `RESET`: `ALL`, a setting's name or one of the spellings
    /// of several words, and nothing else.
    fn setting_operand(&self, toks: &[Token]) -> Result<String, txmodes::ModeError> {
        let end = match toks.last() {
            Some(t) if t.is_punct(";") => toks.len() - 1,
            _ => toks.len(),
        };
        let toks_in = toks.get(..end).unwrap_or(toks);
        let words = |w: &[&str]| {
            toks_in.len() > w.len()
                && w.iter()
                    .zip(toks_in.iter().skip(1))
                    .all(|(w, t)| t.is_word(w))
        };
        let at = |i: usize| {
            if i < end {
                txmodes::ModeError::At(i)
            } else {
                txmodes::ModeError::End
            }
        };
        let (name, next) = if words(&["all"]) {
            ("all".to_owned(), 2)
        } else if words(&["time", "zone"]) {
            ("timezone".to_owned(), 3)
        } else if words(&["transaction", "isolation", "level"]) {
            ("transaction_isolation".to_owned(), 4)
        } else if words(&["session", "authorization"]) {
            ("session_authorization".to_owned(), 3)
        } else {
            // A name, qualified with dots or not.
            let mut name = String::new();
            let mut i = 1;
            loop {
                let reserved = &self.descriptor.session.reserved_words;
                match toks_in.get(i) {
                    Some(t)
                        if t.kind == TokenKind::QuotedIdent
                            || (t.kind == TokenKind::Word
                                && !(i == 1
                                    && reserved
                                        .iter()
                                        .any(|w| t.value.eq_ignore_ascii_case(w)))) =>
                    {
                        name.push_str(&t.value);
                    }
                    _ => return Err(at(i)),
                }
                i += 1;
                if !toks_in.get(i).is_some_and(|t| t.is_punct(".")) {
                    break;
                }
                name.push('.');
                i += 1;
            }
            (name, i)
        };
        if next < end {
            return Err(at(next));
        }
        Ok(name)
    }

    /// Generic session statements: transaction verbs, SET, RESET, SHOW.
    fn session_statement(&self, req: &QueryRequest<'_>) -> Option<StatementResult> {
        let toks = &req.statement.tokens;
        let rules = &self.descriptor.session;
        let s = Subst {
            req,
            captures: &[],
            rows: 0,
        };
        let state = req.session.transaction;
        for tr in &rules.transactions {
            let matches = tr.words.len() <= toks.len()
                && tr.words.iter().zip(toks.iter()).all(|(w, t)| t.is_word(w));
            if !matches {
                continue;
            }
            // `ROLLBACK TO a` and `COMMIT PREPARED 'x'` do not end the block they are sent in.
            let object = toks
                .iter()
                .skip(1)
                .find(|t| !t.is_word("work") && !t.is_word("transaction"));
            if tr.kind != TxKind::Begin
                && object.is_some_and(|t| t.is_word("to") || t.is_word("prepared"))
            {
                return None;
            }
            let mut r = simple_result(&format!("session:{}", tr.words.join(" ")));
            let mut from = tr.words.len();
            let option = |i: usize, w: &str| toks.get(i).is_some_and(|t| t.is_word(w));
            if option(from, "work") || option(from, "transaction") {
                from += 1;
            }
            let mut modes = None;
            let mut chain = false;
            if tr.kind == TxKind::Begin {
                match txmodes::parse_modes(toks, from, false) {
                    Ok(m) => modes = Some(m),
                    Err(at) => return Some(syntax_error(req, at)),
                }
            } else {
                // `[AND [NO] CHAIN]`, then nothing.
                let end = match toks.last() {
                    Some(t) if t.is_punct(";") => toks.len() - 1,
                    _ => toks.len(),
                };
                let at = |i: usize| {
                    if i < end {
                        txmodes::ModeError::At(i)
                    } else {
                        txmodes::ModeError::End
                    }
                };
                let mut i = from;
                if option(i, "and") {
                    let no = option(i + 1, "no");
                    i += 1 + usize::from(no);
                    if !option(i, "chain") {
                        return Some(syntax_error(req, at(i)));
                    }
                    i += 1;
                    chain = !no;
                }
                if i < end {
                    return Some(syntax_error(req, at(i)));
                }
            }
            match (tr.kind, state) {
                (TxKind::Begin, TxStatus::Idle) => {
                    r.effects.push(Effect::Begin);
                    r.completion = Completion::Tag(tr.tag.clone());
                }
                (TxKind::Begin, TxStatus::InBlock) => {
                    if let Some(n) = &rules.begin_in_block_notice {
                        r.notices.push(s.fields(n));
                    }
                    r.completion = Completion::Tag(tr.tag.clone());
                }
                (TxKind::Begin, TxStatus::Failed) => return None,
                (TxKind::Commit | TxKind::Rollback, TxStatus::Idle) if chain => {
                    let key = if tr.kind == TxKind::Commit {
                        "commit_chain_outside_block"
                    } else {
                        "rollback_chain_outside_block"
                    };
                    r.error = Some(ErrorOut::Persona {
                        key: key.into(),
                        vars: Vec::new(),
                    });
                }
                (TxKind::Commit | TxKind::Rollback, TxStatus::Idle) => {
                    let notice = tr.no_transaction_notice.as_ref();
                    if let Some(n) = notice.or(rules.no_transaction_notice.as_ref()) {
                        r.notices.push(s.fields(n));
                    }
                    r.completion = Completion::Tag(tr.tag.clone());
                }
                (TxKind::Commit, TxStatus::InBlock) => {
                    r.effects.push(Effect::Commit);
                    r.completion = Completion::Tag(tr.tag.clone());
                }
                (TxKind::Commit, TxStatus::Failed) => {
                    r.effects.push(Effect::Rollback);
                    r.completion = Completion::Tag(rules.commit_in_failed_tag.clone());
                }
                (TxKind::Rollback, _) => {
                    r.effects.push(Effect::Rollback);
                    r.completion = Completion::Tag(tr.tag.clone());
                }
            }
            if let Some(m) = modes
                && m != txmodes::Modes::default()
            {
                r.effects.push(mode_effect(m, false));
            }
            if chain && state != TxStatus::Idle {
                r.effects.push(Effect::Chain);
            }
            return Some(r);
        }
        let first = toks.first()?;
        // The parser refuses what stands behind `SHOW` or `RESET` in a failed block too.
        let operand = if first.is_word("show") || first.is_word("reset") {
            match self.setting_operand(toks) {
                Ok(name) => Some(name),
                Err(at) => return Some(syntax_error(req, at)),
            }
        } else {
            None
        };
        if state == TxStatus::Failed {
            return None;
        }
        if first.is_word("set") {
            if let Some(r) = self.set_modes(req) {
                return Some(r);
            }
            let mut i = 1;
            let local = toks.get(i).is_some_and(|t| t.is_word("local"));
            if local || toks.get(i).is_some_and(|t| t.is_word("session")) {
                i += 1;
            }
            // SET TIME ZONE x, SET NAMES x, SET SCHEMA x
            let next_is_value = toks
                .get(i + 1)
                .is_some_and(|t| t.kind == TokenKind::String || t.is_word("default"));
            // The forms with `TO` or `=`, whose values are a list.
            let mut listed = false;
            let (name, value_from) = if toks.get(i).is_some_and(|t| t.is_word("time"))
                && toks.get(i + 1).is_some_and(|t| t.is_word("zone"))
            {
                ("timezone".to_owned(), i + 2)
            } else if toks.get(i).is_some_and(|t| t.is_word("names"))
                && (next_is_value || toks.get(i + 1).is_none())
            {
                ("client_encoding".to_owned(), i + 1)
            } else if toks.get(i).is_some_and(|t| t.is_word("schema")) && next_is_value {
                ("search_path".to_owned(), i + 1)
            } else {
                let mut name = String::new();
                let mut j = i;
                while let Some(t) = toks.get(j) {
                    if t.is_word("to") || t.is_punct("=") {
                        break;
                    }
                    if !matches!(t.kind, TokenKind::Word | TokenKind::QuotedIdent)
                        && !t.is_punct(".")
                    {
                        return None;
                    }
                    name.push_str(&t.value);
                    j += 1;
                }
                if name.is_empty() || toks.get(j).is_none() {
                    return None;
                }
                listed = true;
                (name, j + 1)
            };
            if matches!(
                name.as_str(),
                "transaction" | "constraints" | "role" | "session"
            ) {
                return None;
            }
            let mut rest = toks.get(value_from..).unwrap_or_default();
            if let Some((last, head)) = rest.split_last()
                && last.is_punct(";")
            {
                rest = head;
            }
            // `SET NAMES` alone is the default; other forms need a value.
            let names = name == "client_encoding" && value_from == toks.len();
            if rest.is_empty() && !names {
                return None;
            }
            // A list has no empty element.
            let comma =
                |i: Option<usize>| i.and_then(|i| rest.get(i)).is_some_and(|t| t.is_punct(","));
            let after_comma = |k: usize| comma(k.checked_sub(1));
            if let Some(k) = (0..rest.len())
                .find(|&k| comma(Some(k)) && (k == 0 || k + 1 == rest.len() || after_comma(k)))
            {
                // A comma the list ends with leaves the statement short.
                let trailing = k > 0 && k + 1 == rest.len() && !after_comma(k);
                let at = if trailing {
                    txmodes::ModeError::End
                } else {
                    txmodes::ModeError::At(value_from + k)
                };
                return Some(syntax_error(req, at));
            }
            // `TIME ZONE`, `NAMES` and `SCHEMA` take one value.
            if !listed && let Some(k) = (0..rest.len()).find(|&k| comma(Some(k))) {
                return Some(syntax_error(req, txmodes::ModeError::At(value_from + k)));
            }
            let default = rest.len() == 1 && rest.first().is_some_and(|t| t.is_word("default"));
            let reserved = &rules.reserved_words;
            if listed
                && !default
                && !reserved.is_empty()
                && let Some(k) = off_grammar(rest, reserved)
            {
                let at = if k < rest.len() {
                    txmodes::ModeError::At(value_from + k)
                } else {
                    txmodes::ModeError::End
                };
                return Some(syntax_error(req, at));
            }
            let value = if names || default {
                None
            } else {
                Some(set_value(rest))
            };
            let mut r = simple_result("session:set");
            r.effects.push(if local {
                Effect::SetLocal { name, value }
            } else {
                Effect::Set { name, value }
            });
            r.completion = Completion::Tag(rules.set_tag.clone());
            return Some(r);
        }
        if first.is_word("reset") {
            let name = operand?;
            let mut r = simple_result("session:reset");
            if name.eq_ignore_ascii_case("all") {
                r.effects.push(Effect::ResetAll);
            } else {
                r.effects.push(Effect::Set { name, value: None });
            }
            r.completion = Completion::Tag(rules.reset_tag.clone());
            return Some(r);
        }
        if first.is_word("show") {
            let name = operand?;
            if name.eq_ignore_ascii_case("all") {
                return None;
            }
            let mut r = simple_result("session:show");
            match req.session.settings.get(&name.to_ascii_lowercase()) {
                Some((canonical, value)) => {
                    let column = match rules.show.column_name {
                        ShowColumnName::Canonical => canonical.clone(),
                        ShowColumnName::Lowercase => canonical.to_ascii_lowercase(),
                        ShowColumnName::AsWritten => name.clone(),
                    };
                    r.columns = Some(vec![FieldDesc {
                        name: column,
                        table_oid: 0,
                        column: 0,
                        type_oid: rules.show.type_oid,
                        type_size: rules.show.type_size,
                        type_modifier: rules.show.type_modifier,
                        format: 0,
                    }]);
                    r.rows.push(vec![Cell::Value {
                        text: value.as_bytes().to_vec(),
                        binary: None,
                    }]);
                    r.completion = Completion::Tag(rules.show.tag.clone());
                }
                None => {
                    r.error = Some(ErrorOut::Persona {
                        key: "setting_unknown_show".into(),
                        vars: vec![("name".into(), name)],
                    });
                }
            }
            return Some(r);
        }
        None
    }
}

impl QueryResponder for RecordedResponder {
    fn respond<'a>(&'a self, req: &'a QueryRequest<'a>) -> BoxFuture<'a, Answer> {
        let st = req.statement;
        let forms = StatementForms {
            raw: &st.raw,
            normalized: &st.normalized,
            normalized_literals: &st.normalized_literals,
        };
        let candidates = self.index.candidates(&forms);
        // Statements recorded as written come first, then the server's files, then the
        // families (`prefix` and `pattern` rules).
        let recorded = |families: bool| {
            candidates.iter().find_map(|c| {
                let x = self.descriptor.exchanges.get(c.index)?;
                let family = matches!(x.rule, MatchRule::Prefix(_) | MatchRule::Pattern(_));
                if family != families
                    || (req.whole_query && !matches!(x.rule, MatchRule::Exact(_)))
                    || !when_holds(&x.when, req)
                {
                    return None;
                }
                Some(Answer::Results(self.results_for(x, &c.captures, req)))
            })
        };
        let answer = recorded(false)
            .or_else(|| self.server_file(req).map(|r| Answer::Results(vec![r])))
            .or_else(|| recorded(true));
        let answer = answer.unwrap_or_else(|| {
            if req.whole_query {
                return Answer::Miss;
            }
            if let Some(r) = self.session_statement(req) {
                return Answer::Results(vec![r]);
            }
            if req.session.transaction == TxStatus::Failed {
                let mut r = simple_result("session:failed_transaction");
                r.error = Some(ErrorOut::Persona {
                    key: "in_failed_transaction".into(),
                    vars: Vec::new(),
                });
                return Answer::Results(vec![r]);
            }
            Answer::Miss
        });
        Box::pin(async move { answer })
    }

    fn function_call<'a>(&'a self, req: &'a FunctionRequest<'a>) -> BoxFuture<'a, FunctionAnswer> {
        let ans = match self.descriptor.functions.iter().find(|f| f.oid == req.oid) {
            None => FunctionAnswer::Miss,
            Some(f) => {
                let render = |t: &Template| {
                    t.render(&|n, a| {
                        Common {
                            conn: req.conn,
                            session: req.session,
                            facts: req.facts,
                            now: req.now,
                            offset: req.utc_offset_minutes,
                            pid: req.pid,
                        }
                        .resolve(n, a)
                    })
                };
                if let Some(e) = &f.error {
                    FunctionAnswer::Error(match e {
                        ErrorRef::Key { key, vars } => ErrorOut::Persona {
                            key: key.clone(),
                            vars: vars.iter().map(|(k, v)| (k.clone(), render(v))).collect(),
                        },
                        ErrorRef::Inline(spec) => ErrorOut::Fields(
                            spec.fields
                                .iter()
                                .map(|(c, v)| {
                                    (c.as_bytes().first().copied().unwrap_or(b'M'), render(v))
                                })
                                .collect(),
                        ),
                    })
                } else {
                    FunctionAnswer::Value(f.result.as_ref().map(|v| match v {
                        ValueSpec::Text(s) => s.as_bytes().to_vec(),
                        ValueSpec::Form(ValueForm::Hex(h)) => hex::decode(h).unwrap_or_default(),
                        ValueSpec::Form(ValueForm::Template(t)) => render(t).into_bytes(),
                        ValueSpec::Form(ValueForm::Both { binary_hex, .. }) => {
                            hex::decode(binary_hex).unwrap_or_default()
                        }
                    }))
                }
            }
        };
        Box::pin(async move { ans })
    }
}
