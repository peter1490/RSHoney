//! Statement answers: the [`QueryResponder`] trait, session state, and the recorded-exchange
//! responder with its descriptor format (`rsh-mysql-exchanges/1`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use rsh_base::{BoxFuture, ConnInfo};
use serde::{Deserialize, Serialize};

use crate::classify::StatementClass;
use crate::codec::{BinParam, ColumnDef, types};
use crate::matcher::{MatchIndex, MatchRule, StatementForms};
use crate::sqltok::{Dialect, Token, TokenKind};
use crate::template::{Template, render_time};

/// A prepared statement as tracked in the session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedInfo {
    /// Statement text (truncated).
    pub query: String,
    /// Placeholders.
    pub params: usize,
    /// Result columns.
    pub columns: usize,
}

/// Everything the engine knows about the session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionState {
    /// User from the handshake.
    pub user: String,
    /// Current database.
    pub database: Option<String>,
    /// Principal after a successful login.
    pub principal: Option<String>,
    /// System variables: lower-case name → (canonical name, value).
    pub variables: BTreeMap<String, (String, String)>,
    /// User variables (`@x`), lower-case name → value.
    pub user_variables: BTreeMap<String, String>,
    /// Kind of each user variable's value, when the statement that set it showed it.
    #[serde(default)]
    pub user_variable_kinds: BTreeMap<String, UserValueKind>,
    /// Autocommit.
    pub autocommit: bool,
    /// A transaction is open.
    pub in_transaction: bool,
    /// Several statements per query allowed.
    pub multi_statements: bool,
    /// Prepared statements by id.
    pub prepared: BTreeMap<u32, PreparedInfo>,
    /// Statements seen.
    pub statements: u64,
    /// Classes of earlier statements.
    pub history: BTreeSet<StatementClass>,
}

impl SessionState {
    /// Variable value, case-insensitive.
    pub fn variable(&self, name: &str) -> Option<&str> {
        self.variables
            .get(&name.to_ascii_lowercase())
            .map(|(_, v)| v.as_str())
    }
}

/// One statement in its forms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    /// Text as received (trimmed); token spans index into it.
    pub raw: String,
    /// Normalised.
    pub normalized: String,
    /// Normalised with literals as `?`.
    pub normalized_literals: String,
    /// Tokens.
    pub tokens: Vec<Token>,
}

impl Statement {
    /// Number of `?` placeholders.
    pub fn param_count(&self) -> usize {
        self.tokens
            .iter()
            .filter(|t| t.kind == TokenKind::Param)
            .count()
    }

    /// Text of a token as written.
    pub fn text_of<'a>(&'a self, t: &'a Token) -> &'a str {
        self.raw.get(t.span.clone()).unwrap_or(&t.value)
    }
}

/// Where a statement came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryPath {
    /// `COM_QUERY`.
    Query,
    /// `COM_STMT_PREPARE`.
    Prepare,
    /// `COM_STMT_EXECUTE`.
    Execute,
    /// `COM_FIELD_LIST` (as `field_list <table>`).
    FieldList,
}

/// What a responder is asked.
pub struct QueryRequest<'a> {
    /// Connection.
    pub conn: &'a ConnInfo,
    /// Path.
    pub path: QueryPath,
    /// Statement.
    pub statement: &'a Statement,
    /// The statement is a whole multi-statement query (only exact rules apply).
    pub whole_query: bool,
    /// Parameters (execute) or query attributes.
    pub params: Option<&'a [BinParam]>,
    /// Session.
    pub session: &'a SessionState,
    /// Persona facts.
    pub facts: &'a BTreeMap<String, String>,
    /// Clock.
    pub now: SystemTime,
    /// UTC offset for `{now:…}`.
    pub utc_offset_minutes: i32,
    /// Connection id.
    pub conn_id: u32,
}

/// A cell (text form; the engine derives binary forms from the column type).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Cell {
    /// NULL.
    Null,
    /// Value bytes.
    Value(Vec<u8>),
}

/// A state change the engine validates and applies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// `USE db`.
    Use(String),
    /// System variable (`None`: back to the initial value).
    SetVariable {
        /// Name.
        name: String,
        /// Value.
        value: Option<String>,
        /// `GLOBAL`/`PERSIST` scope was written.
        global: bool,
    },
    /// User variable.
    SetUserVariable {
        /// Name without `@`.
        name: String,
        /// Value.
        value: String,
    },
    /// Kind of the value just given to a user variable (follows `SetUserVariable`).
    UserVariableKind {
        /// Name without `@`.
        name: String,
        /// Kind.
        kind: UserValueKind,
    },
    /// Open a transaction.
    Begin,
    /// Commit.
    Commit,
    /// Roll back.
    Rollback,
    /// Empty the handler's `caching_sha2_password` authentication cache.
    FlushAuthCache,
}

/// Kind of a user variable's value, as the literal that set it shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserValueKind {
    /// A string, or an expression the engine does not evaluate.
    #[default]
    String,
    /// An integer literal (or `TRUE`/`FALSE`).
    Integer,
    /// A literal with a decimal point.
    Decimal,
    /// A literal with an exponent.
    Real,
    /// `NULL`.
    Null,
    /// A hexadecimal or bit literal: a binary string.
    Binary,
}

/// An error to send.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorOut {
    /// Explicit fields.
    Fields {
        /// Code.
        code: u16,
        /// SQL state.
        state: String,
        /// Message.
        message: String,
    },
    /// A persona error with variables.
    Persona {
        /// Key.
        key: String,
        /// Variables.
        vars: Vec<(String, String)>,
    },
}

/// OK packet contents.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OkInfo {
    /// Affected rows.
    pub affected_rows: u64,
    /// Last insert id.
    pub last_insert_id: u64,
    /// Info text.
    pub info: String,
}

/// One result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementResult {
    /// Exchange id or session rule.
    pub source: String,
    /// Result-set columns (`None`: OK or error).
    pub columns: Option<Vec<ColumnDef>>,
    /// Rows (text form).
    pub rows: Vec<Vec<Cell>>,
    /// OK packet (when no columns).
    pub ok: OkInfo,
    /// Error instead of a result.
    pub error: Option<ErrorOut>,
    /// Warning count.
    pub warnings: u16,
    /// Extra status bits.
    pub status_add: u16,
    /// State changes.
    pub effects: Vec<Effect>,
}

impl StatementResult {
    /// A result set the engine builds itself.
    pub(crate) fn with_rows(source: &str, columns: Vec<ColumnDef>, rows: Vec<Vec<Cell>>) -> Self {
        let mut r = Self::new(source);
        r.columns = Some(columns);
        r.rows = rows;
        r
    }

    fn new(source: &str) -> Self {
        Self {
            source: source.to_owned(),
            columns: None,
            rows: Vec::new(),
            ok: OkInfo::default(),
            error: None,
            warnings: 0,
            status_add: 0,
            effects: Vec::new(),
        }
    }
}

/// A responder's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Results in order.
    Results(Vec<StatementResult>),
    /// No answer: the persona's miss behaviour applies.
    Miss,
}

/// Answers statements.
pub trait QueryResponder: Send + Sync {
    /// Answers one statement.
    fn respond<'a>(&'a self, req: &'a QueryRequest<'a>) -> BoxFuture<'a, Answer>;
}

/// Always misses.
#[derive(Clone, Copy, Debug, Default)]
pub struct MissResponder;

impl QueryResponder for MissResponder {
    fn respond<'a>(&'a self, _req: &'a QueryRequest<'a>) -> BoxFuture<'a, Answer> {
        Box::pin(async { Answer::Miss })
    }
}

/// Asks `primary`, then `secondary` on a miss.
pub struct FallbackResponder<A, B> {
    /// First.
    pub primary: A,
    /// Second.
    pub secondary: B,
}

impl<A: QueryResponder, B: QueryResponder> QueryResponder for FallbackResponder<A, B> {
    fn respond<'a>(&'a self, req: &'a QueryRequest<'a>) -> BoxFuture<'a, Answer> {
        Box::pin(async move {
            match self.primary.respond(req).await {
                Answer::Miss => self.secondary.respond(req).await,
                a => a,
            }
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Descriptor
// ---------------------------------------------------------------------------------------------

/// Error in a descriptor.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid MySQL exchange descriptor at `{path}`: {reason}")]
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

/// The recorded-exchange descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exchanges {
    /// `rsh-mysql-exchanges/1`.
    pub format: String,
    /// Rows allowed per result.
    #[serde(default = "default_max_rows")]
    pub max_rows: usize,
    /// Generic session statements (default: `SET` and `USE` handled, no transaction verbs,
    /// variable queries left to the exchanges).
    #[serde(default)]
    pub session: SessionRules,
    /// Recorded exchanges.
    #[serde(default)]
    pub exchanges: Vec<Exchange>,
}

fn default_max_rows() -> usize {
    10_000
}

/// How session statements are answered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRules {
    /// Transaction verbs.
    #[serde(default)]
    pub transactions: Vec<TxRule>,
    /// `SET` handled by the engine (OK with effects).
    #[serde(default = "yes")]
    pub set: bool,
    /// `USE` handled by the engine.
    #[serde(default = "yes")]
    pub use_database: bool,
    /// `SELECT @@a, @@b` answered from session variables.
    #[serde(default)]
    pub select_variables: Option<SelectVariables>,
    /// `SHOW [SESSION] VARIABLES [LIKE 'p']` answered from session variables.
    #[serde(default)]
    pub show_variables: Option<ShowVariables>,
    /// `SELECT @a, @b` answered from the session's user variables.
    #[serde(default)]
    pub select_user_variables: Option<SelectUserVariables>,
}

/// Column layout for `SELECT @x`: one template per value kind (the name is the expression
/// as written); a kind without its own template uses `string`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectUserVariables {
    /// A string value (and any kind without a template).
    pub string: ColumnSpec,
    /// An integer value.
    #[serde(default)]
    pub integer: Option<ColumnSpec>,
    /// A decimal value.
    #[serde(default)]
    pub decimal: Option<ColumnSpec>,
    /// A floating-point value.
    #[serde(default)]
    pub real: Option<ColumnSpec>,
    /// A variable set to `NULL` (the cell is NULL).
    #[serde(default)]
    pub null: Option<ColumnSpec>,
    /// An integer above the signed 64-bit range (absent: `integer`).
    #[serde(default)]
    pub unsigned: Option<ColumnSpec>,
    /// A variable never set (absent: `null`).
    #[serde(default)]
    pub unset: Option<ColumnSpec>,
    /// A hexadecimal or bit literal (absent: `string`).
    #[serde(default)]
    pub binary: Option<ColumnSpec>,
}

impl SelectUserVariables {
    fn column(&self, kind: UserValueKind) -> &ColumnSpec {
        let c = match kind {
            UserValueKind::String => None,
            UserValueKind::Integer => self.integer.as_ref(),
            UserValueKind::Decimal => self.decimal.as_ref(),
            UserValueKind::Real => self.real.as_ref(),
            UserValueKind::Null => self.null.as_ref(),
            UserValueKind::Binary => self.binary.as_ref(),
        };
        c.unwrap_or(&self.string)
    }
}

fn yes() -> bool {
    true
}

impl Default for SessionRules {
    fn default() -> Self {
        Self {
            transactions: Vec::new(),
            set: true,
            use_database: true,
            select_variables: None,
            show_variables: None,
            select_user_variables: None,
        }
    }
}

/// A transaction verb.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TxRule {
    /// Leading words.
    pub words: Vec<String>,
    /// Effect.
    pub kind: TxKind,
}

/// Transaction effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxKind {
    /// Begin.
    Begin,
    /// Commit.
    Commit,
    /// Roll back.
    Rollback,
}

/// Column layout for `SELECT @@var`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectVariables {
    /// Column template; the name is the expression as written.
    pub column: ColumnSpec,
    /// Variables with another column type (numbers, booleans), first match wins.
    #[serde(default)]
    pub typed: Vec<TypedVariables>,
    /// Deprecated variables: each one selected adds a warning.
    #[serde(default)]
    pub deprecated: Vec<String>,
}

/// Variables selected with their own column template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypedVariables {
    /// Variable names (lower case).
    pub variables: Vec<String>,
    /// Column template; the name is the expression as written.
    pub column: ColumnSpec,
    /// Value shown for a stored value (`ON` shown as `1`, `null`: NULL); others are shown
    /// as stored.
    #[serde(default)]
    pub values: BTreeMap<String, Option<String>>,
}

/// Column layout for `SHOW VARIABLES`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShowVariables {
    /// Name column.
    pub name_column: ColumnSpec,
    /// Value column.
    pub value_column: ColumnSpec,
    /// Extra status bits of the result (for example `no_index_used`, 32).
    #[serde(default)]
    pub status_add: u16,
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
    #[serde(default)]
    pub when: When,
    /// Results in order.
    #[serde(default)]
    pub results: Vec<ResultSpec>,
    /// Not answered here: the statement is a miss (for a twin) even though a later, broader
    /// rule would match it (for example a query on a table that exists, before a rule that
    /// answers "table doesn't exist"). `results` must then be empty.
    #[serde(default)]
    pub miss: bool,
}

/// Conditions on the session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct When {
    /// Current database in the list (`""` for none).
    #[serde(default)]
    pub database: Option<Vec<String>>,
    /// User in the list.
    #[serde(default)]
    pub user: Option<Vec<String>>,
    /// Transaction open or not.
    #[serde(default)]
    pub in_transaction: Option<bool>,
    /// Variables with these values.
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
    /// Statement parameters (text of each, `null` for NULL). Applies at execute time.
    #[serde(default)]
    pub params: Option<Vec<Option<String>>>,
}

/// A column.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColumnSpec {
    /// Catalog.
    #[serde(default = "def")]
    pub catalog: String,
    /// Schema (templated).
    #[serde(default)]
    pub schema: Template,
    /// Table alias.
    #[serde(default)]
    pub table: String,
    /// Physical table.
    #[serde(default)]
    pub org_table: String,
    /// Column alias (templated).
    #[serde(default)]
    pub name: Template,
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
    /// MariaDB extended metadata type name, sent when `extended_metadata` is negotiated.
    #[serde(default)]
    pub extended_type: Option<String>,
    /// MariaDB extended metadata format, sent when `extended_metadata` is negotiated.
    #[serde(default)]
    pub extended_format: Option<String>,
}

fn def() -> String {
    "def".into()
}

/// A cell value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ValueSpec {
    /// Literal text.
    Text(String),
    /// Hex bytes or a template.
    Form(ValueForm),
}

/// Non-literal values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ValueForm {
    /// Raw bytes.
    Hex(String),
    /// Templated text.
    Template(Template),
}

/// Error reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ErrorRef {
    /// Persona error.
    Key {
        /// Key.
        key: String,
        /// Variables (templated).
        #[serde(default)]
        vars: BTreeMap<String, Template>,
    },
    /// Inline.
    Inline {
        /// Code.
        code: u16,
        /// SQL state.
        state: String,
        /// Message (templated).
        message: Template,
    },
}

/// OK packet template.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OkSpec {
    /// Affected rows.
    #[serde(default)]
    pub affected_rows: u64,
    /// Last insert id.
    #[serde(default)]
    pub last_insert_id: u64,
    /// Info text.
    #[serde(default)]
    pub info: Template,
}

/// Effect in a descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EffectSpec {
    /// Change database.
    Use(String),
    /// Set a variable.
    Set {
        /// Name.
        name: String,
        /// Value.
        value: String,
    },
    /// Begin.
    Begin,
    /// Commit.
    Commit,
    /// Roll back.
    Rollback,
    /// Empty the authentication cache.
    FlushAuthCache,
}

/// One recorded result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultSpec {
    /// Result-set columns.
    #[serde(default)]
    pub columns: Option<Vec<ColumnSpec>>,
    /// Rows (`null` cells are NULL).
    #[serde(default)]
    pub rows: Vec<Vec<Option<ValueSpec>>>,
    /// OK packet (when no columns and no error).
    #[serde(default)]
    pub ok: Option<OkSpec>,
    /// Error.
    #[serde(default)]
    pub error: Option<ErrorRef>,
    /// Warning count.
    #[serde(default)]
    pub warnings: u16,
    /// Extra status bits (for example `no_index_used`).
    #[serde(default)]
    pub status_add: u16,
    /// State changes.
    #[serde(default, with = "serde_yaml_ng::with::singleton_map_recursive")]
    pub effects: Vec<EffectSpec>,
}

const SUBSTITUTIONS: &[&str] = &[
    "conn.id",
    "conn.peer_ip",
    "conn.peer_port",
    "session.user",
    "session.database",
    "now",
    "now_unix",
    "rows",
];
const SUBSTITUTION_PREFIXES: &[&str] = &["var.", "uservar.", "fact.", "match.", "param."];

fn known_substitution(n: &str) -> bool {
    SUBSTITUTIONS.contains(&n) || SUBSTITUTION_PREFIXES.iter().any(|p| n.starts_with(p))
}

fn check_tpl(t: &Template, path: &str) -> Result<(), DescriptorError> {
    t.check(&known_substitution)
        .map_err(|e| derr(path, e.to_string()))
}

fn check_column(c: &ColumnSpec, path: &str) -> Result<(), DescriptorError> {
    check_tpl(&c.schema, path)?;
    check_tpl(&c.name, path)?;
    if types::by_name(&c.type_name).is_none() {
        return Err(derr(path, format!("unknown type `{}`", c.type_name)));
    }
    Ok(())
}

impl Exchanges {
    /// Validates and compiles the descriptor.
    pub fn compile(self) -> Result<RecordedResponder, DescriptorError> {
        if self.format != "rsh-mysql-exchanges/1" {
            return Err(derr("format", "expected rsh-mysql-exchanges/1"));
        }
        let mut ids = BTreeSet::new();
        for (i, x) in self.exchanges.iter().enumerate() {
            let p = format!("exchanges[{i}]");
            if !ids.insert(x.id.as_str()) {
                return Err(derr(&p, format!("duplicate id `{}`", x.id)));
            }
            if x.miss && !x.results.is_empty() {
                return Err(derr(&p, "an exchange with `miss` has no results"));
            }
            if !x.miss && x.results.is_empty() {
                return Err(derr(&p, "at least one result is required"));
            }
            for (j, r) in x.results.iter().enumerate() {
                let rp = format!("{p}.results[{j}]");
                let kinds = usize::from(r.columns.is_some())
                    + usize::from(r.ok.is_some())
                    + usize::from(r.error.is_some());
                if kinds != 1 {
                    return Err(derr(
                        &rp,
                        "exactly one of `columns`, `ok` and `error` is required",
                    ));
                }
                if r.rows.len() > self.max_rows {
                    return Err(derr(&rp, "more rows than max_rows"));
                }
                if r.columns.is_none() && !r.rows.is_empty() {
                    return Err(derr(&rp, "rows need columns"));
                }
                if let Some(cols) = &r.columns {
                    for (k, c) in cols.iter().enumerate() {
                        check_column(c, &format!("{rp}.columns[{k}]"))?;
                    }
                    for (k, row) in r.rows.iter().enumerate() {
                        if row.len() != cols.len() {
                            return Err(derr(
                                format!("{rp}.rows[{k}]"),
                                "cell count differs from column count",
                            ));
                        }
                        for (c, v) in row.iter().enumerate() {
                            let vp = format!("{rp}.rows[{k}][{c}]");
                            match v {
                                Some(ValueSpec::Form(ValueForm::Hex(h))) => {
                                    hex::decode(h).map_err(|_| derr(&vp, "not hex"))?;
                                }
                                Some(ValueSpec::Form(ValueForm::Template(t))) => check_tpl(t, &vp)?,
                                _ => {}
                            }
                        }
                    }
                }
                if let Some(o) = &r.ok {
                    check_tpl(&o.info, &format!("{rp}.ok.info"))?;
                }
                match &r.error {
                    Some(ErrorRef::Key { vars, .. }) => {
                        for t in vars.values() {
                            check_tpl(t, &format!("{rp}.error"))?;
                        }
                    }
                    Some(ErrorRef::Inline { state, message, .. }) => {
                        if state.len() != 5 {
                            return Err(derr(format!("{rp}.error"), "state must be 5 characters"));
                        }
                        check_tpl(message, &format!("{rp}.error"))?;
                    }
                    None => {}
                }
            }
        }
        if let Some(sv) = &self.session.select_variables {
            check_column(&sv.column, "session.select_variables.column")?;
            for (i, t) in sv.typed.iter().enumerate() {
                check_column(
                    &t.column,
                    &format!("session.select_variables.typed[{i}].column"),
                )?;
            }
        }
        if let Some(sv) = &self.session.show_variables {
            check_column(&sv.name_column, "session.show_variables.name_column")?;
            check_column(&sv.value_column, "session.show_variables.value_column")?;
        }
        if let Some(su) = &self.session.select_user_variables {
            let p = "session.select_user_variables";
            check_column(&su.string, &format!("{p}.string"))?;
            for (n, c) in [
                ("integer", &su.integer),
                ("decimal", &su.decimal),
                ("real", &su.real),
                ("null", &su.null),
            ] {
                if let Some(c) = c {
                    check_column(c, &format!("{p}.{n}"))?;
                }
            }
        }
        let index = MatchIndex::build(self.exchanges.iter().map(|x| &x.rule), &Dialect::MYSQL)
            .map_err(|(i, e)| derr(format!("exchanges[{i}].match"), e))?;
        Ok(RecordedResponder {
            descriptor: self,
            index,
        })
    }
}

/// Replays recorded exchanges.
pub struct RecordedResponder {
    descriptor: Exchanges,
    index: MatchIndex,
}

impl std::fmt::Debug for RecordedResponder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordedResponder")
            .field("exchanges", &self.descriptor.exchanges.len())
            .finish()
    }
}

struct Subst<'a> {
    req: &'a QueryRequest<'a>,
    captures: &'a [String],
    rows: usize,
}

impl Subst<'_> {
    fn resolve(&self, name: &str, arg: Option<&str>) -> Option<String> {
        let r = self.req;
        match name {
            "conn.id" => Some(r.conn_id.to_string()),
            "conn.peer_ip" => Some(r.conn.peer.ip().to_string()),
            "conn.peer_port" => Some(r.conn.peer.port().to_string()),
            "session.user" => Some(r.session.user.clone()),
            "session.database" => Some(r.session.database.clone().unwrap_or_default()),
            "rows" => Some(self.rows.to_string()),
            "now" => {
                let nanos = r
                    .now
                    .duration_since(UNIX_EPOCH)
                    .map(|d| i128::try_from(d.as_nanos()).unwrap_or(0))
                    .unwrap_or(0);
                render_time(nanos, arg?, r.utc_offset_minutes)
            }
            "now_unix" => Some(
                r.now
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
                    .to_string(),
            ),
            _ => {
                if let Some(v) = name.strip_prefix("var.") {
                    return r.session.variable(v).map(str::to_owned);
                }
                if let Some(v) = name.strip_prefix("uservar.") {
                    return r
                        .session
                        .user_variables
                        .get(&v.to_ascii_lowercase())
                        .cloned();
                }
                if let Some(f) = name.strip_prefix("fact.") {
                    return r.facts.get(f).cloned();
                }
                if let Some(n) = name.strip_prefix("match.") {
                    let i: usize = n.parse().ok()?;
                    return self.captures.get(i.checked_sub(1)?).cloned();
                }
                if let Some(n) = name.strip_prefix("param.") {
                    let i: usize = n.parse().ok()?;
                    let p = r.params?.get(i.checked_sub(1)?)?;
                    return p.display.clone();
                }
                None
            }
        }
    }

    fn render(&self, t: &Template) -> String {
        t.render(&|n, a| self.resolve(n, a))
    }
}

fn column_def(c: &ColumnSpec, s: &Subst<'_>, name_override: Option<&str>) -> ColumnDef {
    let name = name_override.map_or_else(|| s.render(&c.name), str::to_owned);
    ColumnDef {
        catalog: c.catalog.clone(),
        schema: s.render(&c.schema),
        table: c.table.clone(),
        org_table: c.org_table.clone(),
        // The reference leaves org_name empty for expressions such as `@@version`, whatever
        // the alias (captured-mysql-8.4.13, recon-erp): the spec's value is kept.
        org_name: c.org_name.clone(),
        name,
        charset: c.charset,
        length: c.length,
        type_code: types::by_name(&c.type_name).unwrap_or(types::VAR_STRING),
        flags: c.flags,
        decimals: c.decimals,
        extended_type: c.extended_type.clone(),
        extended_format: c.extended_format.clone(),
    }
}

fn when_holds(w: &When, req: &QueryRequest<'_>) -> bool {
    let s = req.session;
    if let Some(dbs) = &w.database {
        let cur = s.database.as_deref().unwrap_or("");
        if !dbs.iter().any(|d| d == cur) {
            return false;
        }
    }
    if let Some(us) = &w.user
        && !us.contains(&s.user)
    {
        return false;
    }
    if let Some(t) = w.in_transaction
        && t != s.in_transaction
    {
        return false;
    }
    for (k, v) in &w.variables {
        if s.variable(k) != Some(v.as_str()) {
            return false;
        }
    }
    if let Some(ps) = &w.params {
        let Some(vals) = req.params.filter(|_| req.path == QueryPath::Execute) else {
            // Prepare time: parameters are unknown; the description still applies.
            return req.path == QueryPath::Prepare;
        };
        if ps.len() != vals.len() {
            return false;
        }
        for (want, got) in ps.iter().zip(vals) {
            match (want, &got.display) {
                (None, None) => {}
                (Some(w), Some(g)) if w == g => {}
                _ => return false,
            }
        }
    }
    true
}

/// SQL `LIKE` with `%` and `_`, case-insensitive, `\` escapes.
fn like(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    // Iterative matcher with backtracking on the last `%`.
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        match p.get(pi) {
            Some('%') => {
                star = Some((pi, ti));
                pi += 1;
            }
            Some('\\') if p.get(pi + 1) == t.get(ti) => {
                pi += 2;
                ti += 1;
            }
            Some('_') => {
                pi += 1;
                ti += 1;
            }
            Some(c) if Some(c) == t.get(ti) => {
                pi += 1;
                ti += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    pi = sp + 1;
                    ti = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    p.get(pi..).unwrap_or_default().iter().all(|&c| c == '%')
}

/// Value text of a `SET` right-hand side.
/// Kind of the value a `SET @x = …` right-hand side gives (a leading sign is ignored).
fn value_kind(toks: &[Token]) -> UserValueKind {
    let toks = match toks {
        [s, rest @ ..] if s.kind == TokenKind::Operator && (s.value == "-" || s.value == "+") => {
            rest
        }
        _ => toks,
    };
    match toks {
        [t] if t.kind == TokenKind::Number => {
            if t.value.contains(['e', 'E']) {
                UserValueKind::Real
            } else if t.value.contains('.') {
                UserValueKind::Decimal
            } else {
                UserValueKind::Integer
            }
        }
        [t] if t.ident_eq("null") => UserValueKind::Null,
        [t] if matches!(t.kind, TokenKind::Hex | TokenKind::Bits) => UserValueKind::Binary,
        [t] if t.ident_eq("true") || t.ident_eq("false") => UserValueKind::Integer,
        _ => UserValueKind::String,
    }
}

/// Whether an integer literal is above the signed 64-bit range.
fn above_signed(written: &str) -> bool {
    let v = written.trim_start_matches('+');
    v.parse::<i64>().is_err() && v.parse::<u64>().is_ok()
}

/// What a server returns for a user variable set from the literal `written`: the bytes of a
/// hexadecimal or bit literal, `1`/`0` for `TRUE`/`FALSE`, a number without its `+`, and a
/// floating-point number written out.
fn literal_value(kind: UserValueKind, written: &str) -> Vec<u8> {
    let number = written.strip_prefix('+').unwrap_or(written);
    let text = match kind {
        UserValueKind::Binary => {
            return binary_literal(written).unwrap_or_else(|| written.as_bytes().to_vec());
        }
        UserValueKind::Integer if written.eq_ignore_ascii_case("true") => "1".into(),
        UserValueKind::Integer if written.eq_ignore_ascii_case("false") => "0".into(),
        UserValueKind::Integer | UserValueKind::Decimal => number.to_owned(),
        UserValueKind::Real => match number.parse::<f64>() {
            Ok(v) if v.is_finite() && v != 0.0 && !(1e-15..1e15).contains(&v.abs()) => {
                format!("{v:e}")
            }
            Ok(v) if v.is_finite() => v.to_string(),
            _ => number.to_owned(),
        },
        UserValueKind::String | UserValueKind::Null => written.to_owned(),
    };
    text.into_bytes()
}

/// The bytes of `0x41`, `X'41'` or `b'01000001'`.
fn binary_literal(written: &str) -> Option<Vec<u8>> {
    let (radix, digits) = match written.as_bytes() {
        [b'0', b'x', ..] => (16, written.get(2..)?),
        [b'x' | b'X', b'\'', .., b'\''] => (16, written.get(2..written.len() - 1)?),
        [b'0', b'b', ..] => (2, written.get(2..)?),
        [b'b' | b'B', b'\'', .., b'\''] => (2, written.get(2..written.len() - 1)?),
        _ => return None,
    };
    let per_byte = if radix == 16 { 2 } else { 8 };
    // Digits fill the bytes from the right.
    let digits = digits.as_bytes();
    let lead = digits.len() % per_byte;
    let byte = |d: &[u8]| u8::from_str_radix(std::str::from_utf8(d).ok()?, radix).ok();
    let mut out = Vec::with_capacity(digits.len() / per_byte + 1);
    if lead != 0 {
        out.push(byte(digits.get(..lead)?)?);
    }
    for chunk in digits.get(lead..)?.chunks(per_byte) {
        out.push(byte(chunk)?);
    }
    Some(out)
}

fn set_value(st: &Statement, toks: &[Token]) -> String {
    match toks {
        [t] if matches!(t.kind, TokenKind::String | TokenKind::QuotedIdent) => t.value.clone(),
        [t] => st.text_of(t).to_owned(),
        _ => {
            let (Some(a), Some(b)) = (toks.first(), toks.last()) else {
                return String::new();
            };
            st.raw
                .get(a.span.start..b.span.end)
                .unwrap_or_default()
                .to_owned()
        }
    }
}

/// Splits tokens on top-level commas.
fn split_commas(toks: &[Token]) -> Vec<&[Token]> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, t) in toks.iter().enumerate() {
        if t.is_punct("(") {
            depth += 1;
        } else if t.is_punct(")") {
            depth = depth.saturating_sub(1);
        } else if t.is_punct(",") && depth == 0 {
            out.push(toks.get(start..i).unwrap_or_default());
            start = i + 1;
        }
    }
    out.push(toks.get(start..).unwrap_or_default());
    out
}

impl RecordedResponder {
    /// Validates and compiles a descriptor.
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
        let mut out = Vec::new();
        for r in &x.results {
            let s = Subst {
                req,
                captures,
                rows: r.rows.len(),
            };
            let mut res = StatementResult::new(&x.id);
            res.warnings = r.warnings;
            res.status_add = r.status_add;
            if let Some(cols) = &r.columns {
                res.columns = Some(cols.iter().map(|c| column_def(c, &s, None)).collect());
                res.rows = r
                    .rows
                    .iter()
                    .map(|row| {
                        row.iter()
                            .map(|v| match v {
                                None => Cell::Null,
                                Some(ValueSpec::Text(t)) => Cell::Value(t.clone().into_bytes()),
                                Some(ValueSpec::Form(ValueForm::Hex(h))) => {
                                    Cell::Value(hex::decode(h).unwrap_or_default())
                                }
                                Some(ValueSpec::Form(ValueForm::Template(t))) => {
                                    Cell::Value(s.render(t).into_bytes())
                                }
                            })
                            .collect()
                    })
                    .collect();
            }
            if let Some(o) = &r.ok {
                res.ok = OkInfo {
                    affected_rows: o.affected_rows,
                    last_insert_id: o.last_insert_id,
                    info: s.render(&o.info),
                };
            }
            res.error = r.error.as_ref().map(|e| match e {
                ErrorRef::Key { key, vars } => ErrorOut::Persona {
                    key: key.clone(),
                    vars: vars.iter().map(|(k, v)| (k.clone(), s.render(v))).collect(),
                },
                ErrorRef::Inline {
                    code,
                    state,
                    message,
                } => ErrorOut::Fields {
                    code: *code,
                    state: state.clone(),
                    message: s.render(message),
                },
            });
            for e in &r.effects {
                res.effects.push(match e {
                    EffectSpec::Use(d) => Effect::Use(d.clone()),
                    EffectSpec::Set { name, value } => Effect::SetVariable {
                        name: name.clone(),
                        value: Some(value.clone()),
                        global: false,
                    },
                    EffectSpec::Begin => Effect::Begin,
                    EffectSpec::Commit => Effect::Commit,
                    EffectSpec::Rollback => Effect::Rollback,
                    EffectSpec::FlushAuthCache => Effect::FlushAuthCache,
                });
            }
            out.push(res);
        }
        out
    }

    /// Generic session statements.
    fn session_statement(&self, req: &QueryRequest<'_>) -> Option<StatementResult> {
        let st = req.statement;
        let toks: &[Token] = match st.tokens.last() {
            Some(t) if t.is_punct(";") => st.tokens.get(..st.tokens.len() - 1).unwrap_or_default(),
            _ => &st.tokens,
        };
        let rules = &self.descriptor.session;
        for tr in &rules.transactions {
            let n = tr.words.len();
            let matches = toks.len() >= n && tr.words.iter().zip(toks).all(|(w, t)| t.ident_eq(w));
            // Allow trailing WORK / modifiers only for single-word verbs.
            if matches && (toks.len() == n || toks.get(n).is_some_and(|t| t.ident_eq("work"))) {
                let mut r = StatementResult::new("session:transaction");
                r.effects.push(match tr.kind {
                    TxKind::Begin => Effect::Begin,
                    TxKind::Commit => Effect::Commit,
                    TxKind::Rollback => Effect::Rollback,
                });
                return Some(r);
            }
        }
        let first = toks.first()?;
        if rules.use_database && first.ident_eq("use") && toks.len() == 2 {
            let db = toks.get(1)?;
            let mut r = StatementResult::new("session:use");
            r.effects.push(Effect::Use(match db.kind {
                TokenKind::QuotedIdent | TokenKind::String => db.value.clone(),
                _ => st.text_of(db).to_owned(),
            }));
            return Some(r);
        }
        if rules.set && first.ident_eq("set") {
            return self.set_statement(st, toks.get(1..).unwrap_or_default());
        }
        if let Some(su) = &rules.select_user_variables
            && first.ident_eq("select")
            && let Some(r) = self.select_user_variables(req, su, toks)
        {
            return Some(r);
        }
        if let Some(sv) = &rules.select_variables
            && first.ident_eq("select")
        {
            return self.select_variables(req, sv, toks);
        }
        if let Some(sv) = &rules.show_variables
            && first.ident_eq("show")
        {
            return self.show_variables(req, sv, toks);
        }
        None
    }

    fn set_statement(&self, st: &Statement, toks: &[Token]) -> Option<StatementResult> {
        let mut r = StatementResult::new("session:set");
        let mut names_result = StatementResult::new("session:set_names");
        // SET NAMES x [COLLATE y] / SET CHARACTER SET x / SET CHARSET x
        if let Some(t) = toks.first() {
            let charset_form = if t.ident_eq("names") || t.ident_eq("charset") {
                Some(1)
            } else if t.ident_eq("character") && toks.get(1).is_some_and(|x| x.ident_eq("set")) {
                Some(2)
            } else {
                None
            };
            if let Some(skip) = charset_form {
                let v = toks.get(skip)?;
                let value = match v.kind {
                    TokenKind::String | TokenKind::QuotedIdent => v.value.clone(),
                    _ => st.text_of(v).to_owned(),
                };
                let names: &[&str] = if skip == 1 && t.ident_eq("names") {
                    &[
                        "character_set_client",
                        "character_set_connection",
                        "character_set_results",
                    ]
                } else {
                    &["character_set_client", "character_set_results"]
                };
                for n in names {
                    names_result.effects.push(Effect::SetVariable {
                        name: (*n).to_owned(),
                        value: Some(value.clone()),
                        global: false,
                    });
                }
                return Some(names_result);
            }
            if t.ident_eq("transaction") || t.ident_eq("password") || t.ident_eq("role") {
                return None;
            }
        }
        for part in split_commas(toks) {
            let mut i = 0;
            let mut global = false;
            if let Some(t) = part.first()
                && t.kind == TokenKind::Word
                && ["session", "local", "global", "persist", "persist_only"]
                    .contains(&t.value.as_str())
            {
                global = !(t.value == "session" || t.value == "local");
                i = 1;
            }
            // `=` may be lexed together with a following sign (`=-1`).
            let eq = part.iter().position(|t| {
                t.kind == TokenKind::Operator
                    && (t.value.starts_with('=') || t.value.starts_with(":="))
            })?;
            if eq <= i {
                return None;
            }
            let lhs = part.get(i..eq)?;
            let op = part.get(eq)?;
            let oplen = if op.value.starts_with(":=") { 2 } else { 1 };
            let rhs = part.get(eq + 1..)?;
            let (value, default) = if op.value.len() == oplen {
                if rhs.is_empty() {
                    return None;
                }
                let default = rhs.len() == 1 && rhs.first().is_some_and(|t| t.ident_eq("default"));
                (set_value(st, rhs), default)
            } else {
                let end = rhs.last().map_or(op.span.end, |t| t.span.end);
                let start = op.span.start.checked_add(oplen)?;
                (st.raw.get(start..end)?.trim().to_owned(), false)
            };
            match lhs {
                [v] if v.kind == TokenKind::Variable && !v.value.starts_with("@@") => {
                    let name = v.value.trim_start_matches('@').to_owned();
                    r.effects.push(Effect::SetUserVariable {
                        name: name.clone(),
                        value,
                    });
                    r.effects.push(Effect::UserVariableKind {
                        name,
                        kind: value_kind(rhs),
                    });
                }
                [v] if v.kind == TokenKind::Variable => {
                    let raw = v.value.trim_start_matches('@');
                    let (scope_global, name) = match raw.split_once('.') {
                        Some(("global" | "persist" | "persist_only", n)) => (true, n),
                        Some((_, n)) => (false, n),
                        None => (false, raw),
                    };
                    r.effects.push(Effect::SetVariable {
                        name: name.to_owned(),
                        value: (!default).then_some(value),
                        global: global || scope_global,
                    });
                }
                [v] if matches!(v.kind, TokenKind::Word | TokenKind::QuotedIdent) => {
                    r.effects.push(Effect::SetVariable {
                        name: v.value.clone(),
                        value: (!default).then_some(value),
                        global,
                    });
                }
                _ => return None,
            }
        }
        Some(r)
    }

    fn select_variables(
        &self,
        req: &QueryRequest<'_>,
        spec: &SelectVariables,
        toks: &[Token],
    ) -> Option<StatementResult> {
        let st = req.statement;
        let body = toks.get(1..)?;
        // Optional trailing `LIMIT n`.
        let body = match body {
            [rest @ .., l, n] if l.ident_eq("limit") && n.kind == TokenKind::Number => rest,
            _ => body,
        };
        let mut names = Vec::new();
        for part in split_commas(body) {
            let alias = |a: &Token| match a.kind {
                TokenKind::Word => Some(st.text_of(a).to_owned()),
                TokenKind::QuotedIdent | TokenKind::String => Some(a.value.clone()),
                _ => None,
            };
            match part {
                [v] if v.kind == TokenKind::Variable && v.value.starts_with("@@") => {
                    names.push((st.text_of(v).to_owned(), v.value.clone()))
                }
                [v, kw, a]
                    if v.kind == TokenKind::Variable
                        && v.value.starts_with("@@")
                        && kw.ident_eq("as") =>
                {
                    names.push((alias(a)?, v.value.clone()))
                }
                _ => return None,
            }
        }
        if names.is_empty() {
            return None;
        }
        let s = Subst {
            req,
            captures: &[],
            rows: 1,
        };
        let mut r = StatementResult::new("session:select_variables");
        let mut cols = Vec::new();
        let mut row = Vec::new();
        for (written, lower) in names {
            let raw = lower.trim_start_matches('@');
            let name = raw
                .strip_prefix("session.")
                .or_else(|| raw.strip_prefix("global."))
                .or_else(|| raw.strip_prefix("local."))
                .unwrap_or(raw);
            let Some(v) = req.session.variable(name) else {
                r.error = Some(ErrorOut::Persona {
                    key: "unknown_variable".into(),
                    vars: vec![("name".into(), name.to_owned())],
                });
                return Some(r);
            };
            let lname = name.to_ascii_lowercase();
            if spec
                .deprecated
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&lname))
            {
                r.warnings = r.warnings.saturating_add(1);
            }
            match spec
                .typed
                .iter()
                .find(|t| t.variables.iter().any(|x| x.eq_ignore_ascii_case(&lname)))
            {
                Some(t) => {
                    cols.push(column_def(&t.column, &s, Some(&written)));
                    row.push(match t.values.get(v) {
                        Some(None) => Cell::Null,
                        Some(Some(x)) => Cell::Value(x.as_bytes().to_vec()),
                        None => Cell::Value(v.as_bytes().to_vec()),
                    });
                }
                None => {
                    cols.push(column_def(&spec.column, &s, Some(&written)));
                    row.push(Cell::Value(v.as_bytes().to_vec()));
                }
            }
        }
        r.columns = Some(cols);
        r.rows.push(row);
        Some(r)
    }

    /// `SELECT @a [AS x], @b …` from the session's user variables; `None` unless every
    /// item is a user variable.
    fn select_user_variables(
        &self,
        req: &QueryRequest<'_>,
        spec: &SelectUserVariables,
        toks: &[Token],
    ) -> Option<StatementResult> {
        let st = req.statement;
        let body = toks.get(1..)?;
        let user = |v: &Token| v.kind == TokenKind::Variable && !v.value.starts_with("@@");
        let mut names = Vec::new();
        for part in split_commas(body) {
            match part {
                [v] if user(v) => names.push((st.text_of(v).to_owned(), v.value.clone())),
                [v, kw, a] if user(v) && kw.ident_eq("as") => {
                    let alias = match a.kind {
                        TokenKind::Word => st.text_of(a).to_owned(),
                        TokenKind::QuotedIdent | TokenKind::String => a.value.clone(),
                        _ => return None,
                    };
                    names.push((alias, v.value.clone()));
                }
                _ => return None,
            }
        }
        if names.is_empty() {
            return None;
        }
        let s = Subst {
            req,
            captures: &[],
            rows: 1,
        };
        let mut r = StatementResult::new("session:select_user_variables");
        let mut cols = Vec::new();
        let mut row = Vec::new();
        for (written, lower) in names {
            let key = lower.trim_start_matches('@').to_ascii_lowercase();
            let value = req.session.user_variables.get(&key);
            let kind = match value {
                None => UserValueKind::Null,
                Some(_) => req
                    .session
                    .user_variable_kinds
                    .get(&key)
                    .copied()
                    .unwrap_or_default(),
            };
            let column = match value {
                None => spec.unset.as_ref().unwrap_or_else(|| spec.column(kind)),
                Some(v) if kind == UserValueKind::Integer && above_signed(v) => {
                    spec.unsigned.as_ref().unwrap_or_else(|| spec.column(kind))
                }
                Some(_) => spec.column(kind),
            };
            cols.push(column_def(column, &s, Some(&written)));
            row.push(match (kind, value) {
                (UserValueKind::Null, _) | (_, None) => Cell::Null,
                (_, Some(v)) => Cell::Value(literal_value(kind, v)),
            });
        }
        r.columns = Some(cols);
        r.rows.push(row);
        Some(r)
    }

    fn show_variables(
        &self,
        req: &QueryRequest<'_>,
        spec: &ShowVariables,
        toks: &[Token],
    ) -> Option<StatementResult> {
        let mut i = 1;
        if toks
            .get(i)
            .is_some_and(|t| t.ident_eq("session") || t.ident_eq("local"))
        {
            i += 1;
        }
        if !toks.get(i)?.ident_eq("variables") {
            return None;
        }
        i += 1;
        let pattern = match toks.get(i..).unwrap_or_default() {
            [] => None,
            [l, p] if l.ident_eq("like") && p.kind == TokenKind::String => Some(p.value.clone()),
            _ => return None,
        };
        let s = Subst {
            req,
            captures: &[],
            rows: 0,
        };
        let mut r = StatementResult::new("session:show_variables");
        r.status_add = spec.status_add;
        r.columns = Some(vec![
            column_def(&spec.name_column, &s, None),
            column_def(&spec.value_column, &s, None),
        ]);
        for (canonical, value) in req.session.variables.values() {
            if pattern.as_deref().is_none_or(|p| like(p, canonical)) {
                r.rows.push(vec![
                    Cell::Value(canonical.as_bytes().to_vec()),
                    Cell::Value(value.as_bytes().to_vec()),
                ]);
            }
        }
        Some(r)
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
        let mut answer = None;
        for c in self.index.candidates(&forms) {
            let Some(x) = self.descriptor.exchanges.get(c.index) else {
                continue;
            };
            if req.whole_query && !matches!(x.rule, MatchRule::Exact(_)) {
                continue;
            }
            if when_holds(&x.when, req) {
                answer = Some(if x.miss {
                    Answer::Miss
                } else {
                    Answer::Results(self.results_for(x, &c.captures, req))
                });
                break;
            }
        }
        let answer = answer.unwrap_or_else(|| {
            if req.whole_query {
                return Answer::Miss;
            }
            match self.session_statement(req) {
                Some(r) => Answer::Results(vec![r]),
                None => Answer::Miss,
            }
        });
        Box::pin(async move { answer })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn like_patterns() {
        assert!(like("%version%", "version_comment"));
        assert!(like("ver_ion", "VERSION"));
        assert!(!like("ver_ion", "versions"));
        assert!(like("%", ""));
        assert!(like("a\\_b", "a_b"));
        assert!(!like("a\\_b", "axb"));
        assert!(like("%a%b%", "xxaxxbxx"));
    }
}
