//! Answers from recorded tables: what a reference answered for a table (or a `SHOW`
//! statement), generalised to other column lists, filters, orders and limits, and to select
//! lists of known functions and literals (`rsh-mysql-exchanges/1`: `tables`, `shows`,
//! `expressions`).
//!
//! This is not a SQL engine. The grammar is deliberately small and strict: anything outside it
//! is "not handled", so the statement falls through to the next rule (and in the end to the
//! persona's miss answer). Work is bounded by the descriptor's row counts and by the limits in
//! this module.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::catalog::{self, CatalogSpec, Handled, TableData, TableState};
use crate::codec::{column_flags, status};
use crate::responder::{
    Cell, ColumnSpec, Effect, ErrorOut, ErrorRef, QueryRequest, SelectVariables, StatementResult,
    Subst, ValueForm, ValueSpec, When, column_def, variable_layout, when_holds,
};
use crate::sqltok::{Token, TokenKind};

/// Select-list items a statement may have.
const MAX_ITEMS: usize = 64;
/// Comparisons a `WHERE` clause may hold.
const MAX_CONDITIONS: usize = 64;
/// Parenthesis depth of a `WHERE` clause or an expression.
const MAX_DEPTH: usize = 8;
/// Values of an `IN (…)` list.
const MAX_IN: usize = 256;
/// Characters of a `LIKE` pattern.
const MAX_LIKE: usize = 256;

/// How a result column of a table is named when the query gives no alias.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnNames {
    /// As the query wrote it (tables).
    #[default]
    Written,
    /// As the table defines it (the views of `information_schema`).
    Defined,
}

/// Where a table's rows come from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RowSource {
    /// The descriptor's `rows`.
    #[default]
    Recorded,
    /// One row (name, value) per variable of the session.
    SessionVariables,
    /// One row (name, value) per variable of the session, with the GLOBAL value.
    GlobalVariables,
}

/// The rows recorded cover only these values of one column.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Partial {
    /// Column name.
    pub column: String,
    /// Values whose rows are all recorded.
    pub values: Vec<String>,
    /// A query restricted to names of `name_column` is answered when every row of this table
    /// with such a name has one of `values` in `column`.
    #[serde(default)]
    pub listing: Option<String>,
    /// The column of names, here and in `listing`.
    #[serde(default)]
    pub name_column: Option<String>,
}

/// A recorded table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableSpec {
    /// Identifier, reported as `table:<id>` (or `show:<id>` of the rule that reads it).
    pub id: String,
    /// Schema a `SELECT` names it by (empty: only `SHOW` rules read it).
    #[serde(default)]
    pub schema: String,
    /// Table name a `SELECT` names it by.
    #[serde(default)]
    pub name: String,
    /// Result-column names without an alias.
    #[serde(default)]
    pub names: ColumnNames,
    /// Columns, in the table's order. `name` is the column's name.
    pub columns: Vec<ColumnSpec>,
    /// Rows, in the order the reference answered them.
    #[serde(default)]
    pub rows: Vec<Vec<Option<ValueSpec>>>,
    /// Where the rows come from.
    #[serde(default)]
    pub rows_from: RowSource,
    /// Sessions that may read it (the first table of a name whose conditions hold wins).
    #[serde(default)]
    pub when: When,
    /// Extra status bits of a result.
    #[serde(default)]
    pub status_add: u16,
    /// Warning count of a result.
    #[serde(default)]
    pub warnings: u16,
    /// A query is answered only when it is restricted to the recorded values of a column.
    #[serde(default)]
    pub partial: Option<Partial>,
    /// Columns the server has an index on: a condition on one, or an order that starts with
    /// one, is answered without the `no_index_used` status of `status_add`.
    #[serde(default)]
    pub indexed: Vec<String>,
    /// A query without condition that reads only indexed columns is answered from the index.
    #[serde(default)]
    pub covering: bool,
    /// Columns the rows are sorted by when a query is answered from the index.
    #[serde(default)]
    pub index_order: Vec<String>,
    /// Reading it is reported as needing a stateful server ([`RecordedResponder::escalates`]).
    #[serde(default)]
    pub escalate: bool,
}

impl TableSpec {
    /// A table of these columns and no recorded rows, for one a session holds.
    pub(crate) fn computed(schema: &str, name: &str, columns: Vec<ColumnSpec>) -> Self {
        Self {
            id: "session".into(),
            schema: schema.to_owned(),
            name: name.to_owned(),
            names: ColumnNames::Written,
            columns,
            rows: Vec::new(),
            rows_from: RowSource::Recorded,
            when: When::default(),
            status_add: 0,
            warnings: 0,
            partial: None,
            indexed: Vec::new(),
            covering: false,
            index_order: Vec::new(),
            escalate: false,
        }
    }
}

/// A statement whose answer cannot be told: nothing else may answer it either.
pub(crate) struct Unknowable;

#[allow(
    clippy::large_enum_variant,
    reason = "made and taken apart within one read; a box would allocate on every read"
)]
enum Resolved<'a> {
    Table(Cow<'a, TableSpec>),
    Error(Box<StatementResult>),
    /// Not something the recorded tables or the session know.
    Unrecorded,
}

/// The rows a condition keeps.
pub(crate) struct Filtered {
    pub(crate) keep: Vec<usize>,
    /// The condition is read through an index.
    pub(crate) indexed: bool,
    /// Error keys with the value and column of the conversions the server warns about.
    pub(crate) warnings: Vec<(&'static str, String, String)>,
}

/// The rows of `rows` that the condition `toks` (without `WHERE`) accepts.
pub(crate) fn filter(
    req: &QueryRequest<'_>,
    variables: Option<&SelectVariables>,
    table: &TableSpec,
    database: &str,
    name: &str,
    toks: &[Token],
    rows: &[Vec<Cell>],
) -> Result<Filtered, Refused> {
    let scope = Scope {
        table,
        written: name.to_owned(),
        schema: database.to_owned(),
    };
    let condition = parse_where(req, variables, &scope, toks)?;
    let mut coercions = Coercions::default();
    let keep = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            condition
                .as_ref()
                .is_none_or(|c| c.holds(table, r, &mut coercions))
        })
        .map(|(i, _)| i)
        .collect();
    if coercions.fatal.is_some() {
        return Err(Refused::Unhandled);
    }
    let indexed = condition.as_ref().is_some_and(|c| {
        c.uses(&|i| {
            table.columns.get(i).is_some_and(|column| {
                table
                    .indexed
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(column.name.as_str()))
            })
        })
    });
    Ok(Filtered {
        indexed,
        keep,
        warnings: coercions.warnings(table),
    })
}

/// The statement with its comments removed and one space wherever there was any, strings in
/// single quotes: what the `SHOW` patterns are written for.
fn canonical_text(req: &QueryRequest<'_>) -> Option<String> {
    let raw = &req.statement.raw;
    if raw.len() > MAX_SHOW_STATEMENT {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    let mut end = None;
    for t in statement_tokens(&req.statement.tokens) {
        if end.is_some_and(|e| e < t.span.start) {
            out.push(' ');
        }
        end = Some(t.span.end);
        let written = raw.get(t.span.clone())?;
        match written
            .strip_prefix('"')
            .and_then(|w| w.strip_suffix('"'))
            .filter(|_| t.kind == TokenKind::String)
        {
            Some(inner) => {
                out.push('\'');
                out.push_str(&inner.replace("\"\"", "\"").replace('\'', "''"));
                out.push('\'');
            }
            None => out.push_str(written),
        }
    }
    Some(out)
}

/// `[schema.]name [[AS] alias]` and what follows it.
type From<'t> = (Option<String>, String, Option<String>, &'t [Token]);

fn from_clause<'t>(req: &QueryRequest<'_>, rest: &'t [Token]) -> Option<From<'t>> {
    let (schema, name, mut used) = match rest {
        [a, dot, b, ..] if is_name(a) && dot.is_punct(".") && is_name(b) => {
            (Some(name_of(req, a)), name_of(req, b), 3)
        }
        [a, ..] if is_name(a) => (None, name_of(req, a), 1),
        _ => return None,
    };
    let mut alias = None;
    if rest.get(used).is_some_and(|t| t.is_word("as")) {
        used += 1;
        let t = rest.get(used)?;
        alias = is_name(t).then(|| name_of(req, t));
        alias.as_ref()?;
        used += 1;
    } else if let Some(t) = rest.get(used)
        && is_name(t)
        && ![
            "where",
            "order",
            "limit",
            "group",
            "union",
            "join",
            "having",
            "into",
            "for",
            "lock",
            "procedure",
            "left",
            "right",
            "inner",
            "cross",
            "natural",
            "use",
            "force",
            "ignore",
            "partition",
            "window",
        ]
        .iter()
        .any(|w| t.is_word(w))
    {
        alias = Some(name_of(req, t));
        used += 1;
    }
    Some((schema, name, alias, rest.get(used..)?))
}

/// Columns a query reads.
fn columns_read(
    outputs: &[Output],
    condition: Option<&Condition>,
    order: &[(usize, bool)],
) -> BTreeSet<usize> {
    let mut out: BTreeSet<usize> = order.iter().map(|o| o.0).collect();
    let args = |a: &[Arg], out: &mut BTreeSet<usize>| {
        out.extend(a.iter().filter_map(|a| match a {
            Arg::Column(i) => Some(*i),
            Arg::Literal(_) => None,
        }))
    };
    for o in outputs {
        match &o.kind {
            OutputKind::Column(i) | OutputKind::Count(Some(i)) => {
                out.insert(*i);
            }
            OutputKind::GroupConcat { args: a, .. } | OutputKind::Concat(a) => args(a, &mut out),
            OutputKind::Count(None) | OutputKind::Literal(..) => {}
        }
    }
    if let Some(c) = condition {
        c.columns(&mut out);
    }
    out
}

/// A `SHOW` (or `DESCRIBE`) statement that lists a table's rows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShowSpec {
    /// Identifier, reported as `show:<id>`.
    pub id: String,
    /// Regular expression over the statement as received (without `;`), matched without
    /// regard to case. Named groups `db`, `db2`, `table` and `like` are used below.
    pub pattern: String,
    /// Table id; `{db}` is the database named (else the current one), `{table}` the table.
    pub table: String,
    /// Column a `like` group filters (`{db}` as in `table`).
    #[serde(default)]
    pub like_column: Option<String>,
    /// `LIKE` ignores case.
    #[serde(default)]
    pub like_ignore_case: bool,
    /// The first column's name gets ` (pattern)` when there is a pattern.
    #[serde(default)]
    pub like_suffix: bool,
    /// Extra status bits of a result when there is a pattern (in place of the table's).
    #[serde(default)]
    pub like_status_add: Option<u16>,
    /// Sessions the rule applies to.
    #[serde(default)]
    pub when: When,
    /// Databases that exist (for `missing_database`; empty: not checked).
    #[serde(default)]
    pub databases: Vec<String>,
    /// Error for a database not in `databases`; may use `{db}`.
    #[serde(default)]
    pub missing_database: Option<ErrorRef>,
    /// Error for a table without recorded rows; may use `{db}` and `{table}`.
    #[serde(default)]
    pub missing_table: Option<ErrorRef>,
    /// Table id whose first column names the tables that exist (`{db}` as in `table`): a
    /// statement on one of them without recorded rows is not handled, in place of
    /// `missing_table`.
    #[serde(default)]
    pub listed_in: Option<String>,
    /// Databases whose table names ignore case; the table id takes such a name in lower case.
    #[serde(default)]
    pub ignore_case_databases: Vec<String>,
    /// Warning count (in place of the table's).
    #[serde(default)]
    pub warnings: u16,
}

/// A known function of a select list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionSpec {
    /// The expression in normalised form, or with its literals as `?` (`sleep(?)`).
    pub expr: String,
    /// Result column; its name is the expression as written.
    pub column: ColumnSpec,
    /// Value (absent: NULL).
    #[serde(default)]
    pub value: Option<ValueSpec>,
    /// Warning count it adds.
    #[serde(default)]
    pub warnings: u16,
    /// The first numeric literal is a delay in seconds (`SLEEP`).
    #[serde(default)]
    pub delay: bool,
    /// Sessions it applies to.
    #[serde(default)]
    pub when: When,
    /// Key of the descriptor's `catalog.errors` whose text is the warning it raises.
    #[serde(default)]
    pub note: Option<String>,
}

/// Column layouts and known functions for select lists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expressions {
    /// An integer literal; the length is computed (digits + 1).
    pub integer: ColumnSpec,
    /// A decimal literal; the length and decimals are computed.
    pub decimal: ColumnSpec,
    /// A string literal; the length is computed (4 per character).
    pub string: ColumnSpec,
    /// `NULL`.
    pub null: ColumnSpec,
    /// `TRUE` and `FALSE`.
    pub boolean: ColumnSpec,
    /// A hexadecimal literal; the length is its bytes.
    pub hex: ColumnSpec,
    /// `COUNT(…)`.
    pub count: ColumnSpec,
    /// `GROUP_CONCAT(…)`.
    pub group_concat: ColumnSpec,
    /// `GROUP_CONCAT(…)` over a column with the binary flag (absent: `group_concat`).
    #[serde(default)]
    pub group_concat_binary: Option<ColumnSpec>,
    /// `CONCAT(…)`; the length is the sum of its arguments'.
    pub concat: ColumnSpec,
    /// `+`, `-` and `*` over integer literals; the length follows the operands'. Absent:
    /// such an expression is not handled.
    #[serde(default)]
    pub arithmetic: Option<ColumnSpec>,
    /// `group_concat_max_len`: a longer value is cut, with a warning.
    #[serde(default = "default_group_concat_max")]
    pub group_concat_max_len: usize,
    /// Longest delay a `delay` function causes.
    #[serde(default = "default_max_delay")]
    pub max_delay_ms: u64,
    /// Known functions.
    #[serde(default)]
    pub functions: Vec<FunctionSpec>,
    /// Error for a column a table does not have; may use `{column}` and `{clause}`.
    /// Absent: such a query is not handled.
    #[serde(default)]
    pub unknown_column: Option<ErrorRef>,
}

fn default_group_concat_max() -> usize {
    1024
}

fn default_max_delay() -> u64 {
    10_000
}

/// The compiled `tables`, `shows` and `expressions` of a descriptor.
#[derive(Debug, Default)]
pub(crate) struct Tables {
    shows: Vec<regex::Regex>,
    escalate: BTreeSet<String>,
}

impl Tables {
    /// Checks and compiles; the error names the offending entry.
    pub(crate) fn compile(
        tables: &[TableSpec],
        shows: &[ShowSpec],
    ) -> Result<Self, (String, String)> {
        let mut ids = BTreeSet::new();
        let mut escalate = BTreeSet::new();
        for (i, t) in tables.iter().enumerate() {
            let p = format!("tables[{i}]");
            if !ids.insert(t.id.as_str()) {
                // The same id may be recorded per user (`when`).
                if tables
                    .iter()
                    .take(i)
                    .any(|o| o.id == t.id && o.when == t.when)
                {
                    return Err((p, format!("duplicate id `{}`", t.id)));
                }
            }
            for row in &t.rows {
                if row.len() != t.columns.len() {
                    return Err((p, "cell count differs from column count".into()));
                }
            }
            if t.escalate {
                escalate.insert(format!("table:{}", t.id));
            }
        }
        let mut compiled = Vec::with_capacity(shows.len());
        for (i, s) in shows.iter().enumerate() {
            let re = regex::RegexBuilder::new(&format!(r"(?is)\A(?:{})\z", s.pattern))
                .size_limit(1 << 20)
                .build()
                .map_err(|e| (format!("shows[{i}].pattern"), e.to_string()))?;
            compiled.push(re);
            if tables.iter().any(|t| {
                t.escalate
                    && t.id
                        .starts_with(s.table.split('{').next().unwrap_or_default())
            }) {
                escalate.insert(format!("show:{}", s.id));
            }
        }
        Ok(Self {
            shows: compiled,
            escalate,
        })
    }

    pub(crate) fn escalates(&self, source: &str) -> bool {
        self.escalate.contains(source)
    }
}

/// Longest statement the `SHOW` rules are tried against.
const MAX_SHOW_STATEMENT: usize = 4096;

/// What the descriptor offers this module.
pub(crate) struct Recorded<'a> {
    pub(crate) tables: &'a [TableSpec],
    pub(crate) shows: &'a [ShowSpec],
    pub(crate) expressions: Option<&'a Expressions>,
    pub(crate) variables: Option<&'a SelectVariables>,
    pub(crate) compiled: &'a Tables,
    pub(crate) max_rows: usize,
    pub(crate) catalog: Option<&'a CatalogSpec>,
}

impl<'a> Recorded<'a> {
    /// Answers `req` from a `SHOW` rule, a recorded table or a list of expressions.
    pub(crate) fn answer(&self, req: &QueryRequest<'_>) -> Handled {
        let toks = statement_tokens(&req.statement.tokens);
        let Some(first) = toks.first() else {
            return Handled::No;
        };
        let answer = if first.ident_eq("select") {
            return match self.select_from(req, toks.get(1..).unwrap_or_default()) {
                Ok(Some(r)) => Handled::one(r),
                Ok(None) => Handled::No,
                Err(Unknowable) => Handled::Miss,
            };
        } else if ["show", "describe", "desc", "explain"]
            .iter()
            .any(|w| first.ident_eq(w))
        {
            self.show(req)
        } else {
            None
        };
        answer.map_or(Handled::No, Handled::one)
    }

    /// The result of a `SELECT` given as its tokens, `select` first; `None` when it is not
    /// handled.
    pub(crate) fn select(&self, req: &QueryRequest<'_>, toks: &[Token]) -> Option<StatementResult> {
        if !toks.first()?.ident_eq("select") {
            return None;
        }
        self.select_from(req, toks.get(1..)?).ok().flatten()
    }

    pub(crate) fn table_by_id(&self, id: &str, req: &QueryRequest<'_>) -> Option<&'a TableSpec> {
        self.tables
            .iter()
            .find(|t| t.id == id && when_holds(&t.when, req))
    }

    fn show(&self, req: &QueryRequest<'_>) -> Option<StatementResult> {
        let raw = canonical_text(req)?;
        let raw = raw.as_str();
        for (spec, re) in self.shows.iter().zip(&self.compiled.shows) {
            if !when_holds(&spec.when, req) {
                continue;
            }
            let Some(c) = re.captures(raw) else { continue };
            let group = |n: &str| c.name(n).map(|m| m.as_str().to_owned());
            let mut db = group("db")
                .or_else(|| group("db2"))
                .or_else(|| req.session.database.clone())
                .unwrap_or_default();
            if let Some(own) = spec
                .ignore_case_databases
                .iter()
                .find(|d| d.eq_ignore_ascii_case(&db))
            {
                db.clone_from(own);
            }
            let table = group("table").unwrap_or_default();
            let source = format!("show:{}", spec.id);
            // Such a database's errors name its tables in capitals.
            let ignore_case = spec.ignore_case_databases.contains(&db);
            let shown = if ignore_case {
                table.to_ascii_uppercase()
            } else {
                table.clone()
            };
            let error = |e: &ErrorRef| {
                let mut r = StatementResult::named(&source);
                r.error = Some(error_out(req, e, &[("db", &db), ("table", &shown)]));
                Some(r)
            };
            if !spec.databases.is_empty() && !spec.databases.contains(&db) {
                return error(spec.missing_database.as_ref()?);
            }
            let name = if ignore_case {
                table.to_ascii_lowercase()
            } else {
                table.clone()
            };
            let id = spec.table.replace("{db}", &db).replace("{table}", &name);
            let Some(t) = self.table_by_id(&id, req) else {
                if self.listed(spec, req, &db, &table, ignore_case) {
                    return None;
                }
                match &spec.missing_table {
                    Some(e) => return error(e),
                    None => continue,
                }
            };
            let like = group("like").map(|l| unescape_like(&l));
            if like.as_ref().is_some_and(|l| l.chars().count() > MAX_LIKE) {
                return None;
            }
            let mut rows = rows_of(t, req, self.max_rows);
            if let (Some(pattern), Some(column)) = (&like, &spec.like_column) {
                let i = column_index(t, &column.replace("{db}", &db))?;
                rows.retain(|r| match r.get(i) {
                    Some(Cell::Value(v)) => {
                        let v = String::from_utf8_lossy(v);
                        like_match(pattern, &v, spec.like_ignore_case || ignore_case)
                    }
                    _ => false,
                });
            }
            let s = subst(req, rows.len());
            let columns = t
                .columns
                .iter()
                .enumerate()
                .map(|(i, col)| {
                    let mut def = column_def(col, &s, None);
                    if i == 0
                        && spec.like_suffix
                        && let Some(l) = &like
                    {
                        // A pattern on `information_schema` is compared in capitals.
                        let l = &if ignore_case {
                            l.to_ascii_uppercase()
                        } else {
                            l.clone()
                        };
                        def.name = format!("{} ({l})", def.name);
                        if !def.org_name.is_empty() {
                            def.org_name = format!("{} ({l})", def.org_name);
                        }
                    }
                    def
                })
                .collect();
            let mut r = StatementResult::with_rows(&source, columns, rows);
            r.status_add = match spec.like_status_add {
                Some(st) if like.is_some() => st,
                _ => t.status_add,
            };
            r.warnings = if spec.warnings != 0 {
                spec.warnings
            } else {
                t.warnings
            };
            return Some(r);
        }
        None
    }

    /// `table` is in the list of the database's tables.
    fn listed(
        &self,
        spec: &ShowSpec,
        req: &QueryRequest<'_>,
        db: &str,
        table: &str,
        ignore_case: bool,
    ) -> bool {
        let Some(list) = &spec.listed_in else {
            return false;
        };
        let Some(t) = self.table_by_id(&list.replace("{db}", db), req) else {
            return false;
        };
        rows_of(t, req, self.max_rows)
            .iter()
            .any(|r| match r.first() {
                Some(Cell::Value(v)) if ignore_case => v.eq_ignore_ascii_case(table.as_bytes()),
                Some(Cell::Value(v)) => v == table.as_bytes(),
                _ => false,
            })
    }

    fn select_from(
        &self,
        req: &QueryRequest<'_>,
        toks: &[Token],
    ) -> Result<Option<StatementResult>, Unknowable> {
        let mut toks = toks;
        let mut distinct = false;
        let mut calc_rows = false;
        while let Some(t) = toks.first() {
            if [
                "sql_no_cache",
                "high_priority",
                "sql_small_result",
                "sql_big_result",
                "all",
            ]
            .iter()
            .any(|w| t.is_word(w))
            {
            } else if t.is_word("sql_calc_found_rows") {
                calc_rows = true;
            } else if t.is_word("distinct") {
                distinct = true;
            } else {
                break;
            }
            let Some(rest) = toks.get(1..) else {
                return Ok(None);
            };
            toks = rest;
        }
        let from = depth0(toks, |t| t.is_word("from"));
        let Some(from) = from else {
            return Ok(if calc_rows {
                None
            } else {
                self.expression_list(req, toks)
            });
        };
        let (Some(list), Some(rest)) = (toks.get(..from), toks.get(from.saturating_add(1)..))
        else {
            return Ok(None);
        };
        if rest.len() == 1 && rest.first().is_some_and(|t| t.is_word("dual")) {
            return Ok(self.expression_list(req, list));
        }
        self.table_select(req, list, rest, distinct, calc_rows)
    }

    /// `SELECT f(), 1, 'a', @@v …` without a table.
    fn expression_list(&self, req: &QueryRequest<'_>, toks: &[Token]) -> Option<StatementResult> {
        let ex = self.expressions?;
        let (toks, limit) = match depth0(toks, |t| t.is_word("limit")) {
            Some(at) => (
                toks.get(..at)?,
                parse_limit(toks.get(at.saturating_add(1)..)?)?,
            ),
            None => (toks, parse_limit(&[])?),
        };
        let items = split_top(toks, ",");
        if items.is_empty() || items.len() > MAX_ITEMS {
            return None;
        }
        // A list of variables only is the session rules' business.
        if items
            .iter()
            .all(|i| i.first().is_some_and(|t| t.kind == TokenKind::Variable))
        {
            return None;
        }
        let s = subst(req, 1);
        let mut columns = Vec::new();
        let mut row = Vec::new();
        let mut warnings = 0u16;
        let mut notes = Vec::new();
        let mut delay_ms = 0u64;
        for item in items {
            let (expr, alias) = split_alias(item)?;
            let written = raw_text(req, expr)?;
            let named = |n: String| alias.map_or(n, |a| alias_text(req, a));
            let (mut def, cell) = match expr {
                _ if literal(ex, &s, expr, &written).is_some() => literal(ex, &s, expr, &written)?,
                [t] if t.kind == TokenKind::Hex => {
                    let bytes = crate::sqltok::decode_hex(&t.value)?;
                    let mut d = column_def(&ex.hex, &s, Some(&written));
                    d.length = u32_of(bytes.len());
                    (d, Cell::Value(bytes))
                }
                [t] if t.kind == TokenKind::Variable && t.value.starts_with("@@") => {
                    let v = variable_layout(self.variables?, req, &t.value)?.ok()?;
                    warnings = warnings.saturating_add(u16::from(v.deprecated));
                    (column_def(v.column, &s, Some(&written)), v.cell)
                }
                _ if arithmetic(expr).is_some() => {
                    let (value, length) = arithmetic(expr)?;
                    let text = value.to_string();
                    let mut d = column_def(ex.arithmetic.as_ref()?, &s, Some(&written));
                    d.length = u32_of(length);
                    (d, Cell::Value(text.into_bytes()))
                }
                _ => {
                    let exact =
                        crate::sqltok::normalize(expr, &crate::sqltok::Dialect::MYSQL, false);
                    let loose =
                        crate::sqltok::normalize(expr, &crate::sqltok::Dialect::MYSQL, true);
                    let f = ex.functions.iter().find(|f| {
                        (f.expr == exact || f.expr == loose) && when_holds(&f.when, req)
                    })?;
                    warnings = warnings.saturating_add(f.warnings);
                    if let (Some(key), Some(catalog)) = (&f.note, self.catalog) {
                        notes.extend(catalog::note_of(
                            catalog,
                            req,
                            catalog::NoteLevel::Warning,
                            key,
                            &[],
                        ));
                    }
                    if f.delay {
                        let secs = expr
                            .iter()
                            .find(|t| t.kind == TokenKind::Number)
                            .and_then(|t| t.value.parse::<f64>().ok())
                            .filter(|v| v.is_finite() && *v > 0.0)
                            .unwrap_or(0.0);
                        delay_ms = delay_ms.saturating_add((secs * 1000.0) as u64);
                    }
                    let cell = match &f.value {
                        None => Cell::Null,
                        Some(v) => value_cell(v, &s),
                    };
                    (column_def(&f.column, &s, Some(&written)), cell)
                }
            };
            def.name = named(def.name);
            columns.push(def);
            row.push(cell);
        }
        let mut r = StatementResult::with_rows("expressions", columns, limit.apply(vec![row]));
        r.warnings = warnings;
        if !notes.is_empty() {
            r.effects.push(Effect::Notes(notes));
        }
        if delay_ms > 0 {
            r.effects.push(Effect::Delay(delay_ms.min(ex.max_delay_ms)));
        }
        Some(r)
    }

    /// The table a `SELECT` names, as the session sees it.
    fn resolve_table(
        &self,
        req: &QueryRequest<'_>,
        schema: &str,
        name: &str,
    ) -> Result<Resolved<'a>, Unknowable> {
        let session = req.session;
        let spec = self.catalog;
        let missing = || {
            spec.map(|c| {
                let vars = [("db", schema), ("table", name)];
                Resolved::Error(Box::new(catalog::error_result(
                    c,
                    req,
                    "no_such_table",
                    &vars,
                )))
            })
        };
        let unknown_database = || {
            spec.map(|c| {
                let vars = [("db", schema)];
                Resolved::Error(Box::new(catalog::error_result(
                    c,
                    req,
                    "unknown_database",
                    &vars,
                )))
            })
        };
        if let Some(c) = spec {
            let exists = catalog::database_exists(c, req, schema);
            if !exists
                && session.dropped_databases.iter().any(|d| d == schema)
                && let Some(r) = unknown_database()
            {
                return Ok(r);
            }
            match session.catalog.table(schema, name).map(|t| &t.state) {
                Some(TableState::Dropped) => return Ok(missing().unwrap_or(Resolved::Unrecorded)),
                Some(TableState::Opaque) => return Err(Unknowable),
                Some(TableState::Data(d)) => {
                    let t = self
                        .session_table(c, req, schema, name, d)
                        .ok_or(Unknowable)?;
                    return Ok(Resolved::Table(Cow::Owned(t)));
                }
                None if exists && session.created_databases.iter().any(|d| d == schema) => {
                    return Ok(missing().unwrap_or(Resolved::Unrecorded));
                }
                None => {}
            }
        }
        let same = |t: &TableSpec, a: &str, b: &str| {
            if t.schema == "information_schema" {
                a.eq_ignore_ascii_case(b)
            } else {
                a == b
            }
        };
        let found = self.tables.iter().find(|t| {
            !t.schema.is_empty()
                && same(t, &t.schema, schema)
                && same(t, &t.name, name)
                && when_holds(&t.when, req)
        });
        if let Some(t) = found {
            return Ok(Resolved::Table(Cow::Borrowed(t)));
        }
        let Some(c) = spec else {
            return Ok(Resolved::Unrecorded);
        };
        let Some(access) = c.accounts.get(&session.user) else {
            return Ok(Resolved::Unrecorded);
        };
        let ignores_case = c
            .ignore_case_databases
            .iter()
            .any(|d| d.eq_ignore_ascii_case(schema));
        if ignores_case || schema == "performance_schema" || schema == "sys" {
            return Ok(Resolved::Unrecorded);
        }
        if !access.global && !access.databases.iter().any(|d| d == schema) {
            let user = session.user.clone();
            let ip = req.conn.peer.ip().to_string();
            let vars = [
                ("command", "SELECT"),
                ("user", user.as_str()),
                ("ip", ip.as_str()),
                ("table", name),
            ];
            return Ok(Resolved::Error(Box::new(catalog::error_result(
                c,
                req,
                "table_denied",
                &vars,
            ))));
        }
        if !catalog::database_exists(c, req, schema) {
            return Ok(unknown_database().unwrap_or(Resolved::Unrecorded));
        }
        let listed = self
            .table_by_id(&format!("tables.{schema}"), req)
            .is_some_and(|t| {
                rows_of(t, req, self.max_rows)
                    .iter()
                    .any(|r| matches!(r.first(), Some(Cell::Value(v)) if v == name.as_bytes()))
            });
        let recorded = self
            .tables
            .iter()
            .any(|t| t.schema == schema && t.name == name);
        if listed || recorded {
            return Ok(Resolved::Unrecorded);
        }
        Ok(missing().unwrap_or(Resolved::Unrecorded))
    }

    /// The layout and rows of a table the session holds.
    fn session_table(
        &self,
        spec: &CatalogSpec,
        req: &QueryRequest<'_>,
        schema: &str,
        name: &str,
        data: &TableData,
    ) -> Option<TableSpec> {
        let recorded = self
            .tables
            .iter()
            .find(|t| t.schema == schema && t.name == name && when_holds(&t.when, req));
        let mut columns = Vec::with_capacity(data.columns.len());
        for c in &data.columns {
            let own = recorded.and_then(|t| {
                t.columns
                    .iter()
                    .find(|x| x.org_name.eq_ignore_ascii_case(&c.name))
            });
            columns.push(match own {
                Some(x) => x.clone(),
                None => catalog::column_spec(spec, schema, name, c)?,
            });
        }
        let has = |n: &String| data.columns.iter().any(|c| c.name.eq_ignore_ascii_case(n));
        let keys: Vec<String> = data
            .columns
            .iter()
            .filter(|c| c.primary || c.unique || c.multiple)
            .map(|c| c.name.clone())
            .collect();
        let indexed: Vec<String> = match recorded {
            Some(t) => t.indexed.iter().filter(|n| has(n)).cloned().collect(),
            None => keys,
        };
        let primary = data
            .columns
            .iter()
            .filter(|c| c.primary)
            .map(|c| c.name.clone())
            .collect();
        let mut t = TableSpec::computed(schema, name, columns);
        t.indexed = indexed;
        t.index_order = match recorded {
            Some(r) => r.index_order.iter().filter(|n| has(n)).cloned().collect(),
            None => primary,
        };
        t.covering = recorded.is_some_and(|r| r.covering);
        t.status_add = recorded.map_or(status::NO_INDEX_USED, |r| r.status_add);
        let value = |v: &Vec<u8>| match std::str::from_utf8(v) {
            Ok(t) => ValueSpec::Text(t.to_owned()),
            Err(_) => ValueSpec::Form(ValueForm::Hex(hex::encode(v))),
        };
        t.rows = data
            .rows
            .iter()
            .map(|r| r.iter().map(|v| v.as_ref().map(value)).collect())
            .collect();
        Some(t)
    }

    /// Whether the recorded rows of a partially recorded table hold every row the condition
    /// could accept.
    fn complete(
        &self,
        req: &QueryRequest<'_>,
        t: &TableSpec,
        p: &Partial,
        condition: Option<&Condition>,
    ) -> bool {
        let Some(condition) = condition else {
            return false;
        };
        let Some(column) = column_index(t, &p.column) else {
            return false;
        };
        let mut known = p.values.clone();
        // What the session made is known whole.
        known.extend(req.session.created_databases.iter().cloned());
        if condition.restricted_to(column, &known) {
            return true;
        }
        let (Some(listing), Some(name_column)) = (&p.listing, &p.name_column) else {
            return false;
        };
        let Some(names) = column_index(t, name_column).and_then(|i| condition.values_of(i)) else {
            return false;
        };
        let Some(listing) = self.table_by_id(listing, req) else {
            return false;
        };
        let (Some(at_name), Some(at_column)) = (
            column_index(listing, name_column),
            column_index(listing, &p.column),
        ) else {
            return false;
        };
        rows_of(listing, req, self.max_rows).iter().all(|r| {
            let text = |i: usize| match r.get(i) {
                Some(Cell::Value(v)) => String::from_utf8_lossy(v).into_owned(),
                _ => String::new(),
            };
            !names.iter().any(|n| n.eq_ignore_ascii_case(&text(at_name)))
                || known
                    .iter()
                    .any(|k| k.eq_ignore_ascii_case(&text(at_column)))
        })
    }

    /// The syntax error at a token.
    pub(crate) fn syntax_error(
        &self,
        req: &QueryRequest<'_>,
        at: Option<&Token>,
    ) -> Option<StatementResult> {
        let catalog = self.catalog?;
        let t = at?;
        let tail = req.statement.raw.get(t.span.start..)?;
        let mut end = tail.len().min(80);
        while !tail.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        let line = req
            .statement
            .raw
            .get(..t.span.start)
            .map_or(1, |s| s.matches('\n').count().saturating_add(1))
            .to_string();
        let vars = [("near", tail.get(..end)?), ("line", line.as_str())];
        Some(catalog::error_result(catalog, req, "syntax", &vars))
    }

    /// The notes of the implicit conversions, and how many there were.
    fn coercion_notes(
        &self,
        req: &QueryRequest<'_>,
        t: &TableSpec,
        c: &Coercions,
    ) -> (Vec<catalog::Note>, u16) {
        let found = c.warnings(t);
        let count = u16::try_from(c.count()).unwrap_or(u16::MAX);
        let Some(catalog) = self.catalog else {
            return (Vec::new(), count);
        };
        let notes = found
            .iter()
            .filter_map(|(key, value, column)| {
                let vars = [
                    ("value", value.as_str()),
                    ("column", column.as_str()),
                    ("type", "datetime"),
                    ("row", "1"),
                ];
                catalog::note_of(catalog, req, catalog::NoteLevel::Warning, key, &vars)
            })
            .collect();
        (notes, count)
    }

    fn coercion_error(
        &self,
        req: &QueryRequest<'_>,
        t: &TableSpec,
        e: &Fatal,
    ) -> Option<StatementResult> {
        let _ = t;
        match e {
            Fatal::Datetime(value) => {
                let catalog = self.catalog?;
                let vars = [("value", value.as_str())];
                Some(catalog::error_result(catalog, req, "wrong_datetime", &vars))
            }
            Fatal::Unknown => None,
        }
    }

    fn table_select(
        &self,
        req: &QueryRequest<'_>,
        list: &[Token],
        rest: &[Token],
        distinct: bool,
        calc_rows: bool,
    ) -> Result<Option<StatementResult>, Unknowable> {
        let Some(ex) = self.expressions else {
            return Ok(None);
        };
        // FROM [schema.]name [[AS] alias]
        let Some((schema, name, alias, tail)) = from_clause(req, rest) else {
            return Ok(None);
        };
        let Some(schema_name) = schema.or_else(|| req.session.database.clone()) else {
            // A table named without any database (`dual` is none).
            if self.catalog.is_none() || name.eq_ignore_ascii_case("dual") {
                return Ok(None);
            }
            let mut r = StatementResult::named("catalog:no_database");
            r.error = Some(ErrorOut::Persona {
                key: "no_database".into(),
                vars: Vec::new(),
            });
            return Ok(Some(r));
        };
        let t = match self.resolve_table(req, &schema_name, &name)? {
            Resolved::Table(t) => t,
            Resolved::Error(r) => return Ok(Some(*r)),
            Resolved::Unrecorded => return Ok(None),
        };
        let t: &TableSpec = &t;
        let scope = Scope {
            table: t,
            written: alias.clone().unwrap_or_else(|| name.clone()),
            schema: schema_name,
        };

        // Clauses.
        let mut where_toks: &[Token] = &[];
        let mut order_toks: &[Token] = &[];
        let mut limit_toks: &[Token] = &[];
        let mut tail = tail;
        if let [w, after @ ..] = tail
            && w.is_word("where")
        {
            let end =
                depth0(after, |t| t.is_word("order") || t.is_word("limit")).unwrap_or(after.len());
            where_toks = after.get(..end).unwrap_or_default();
            if where_toks.is_empty() {
                return Ok(None);
            }
            tail = after.get(end..).unwrap_or_default();
        }
        if let [o, by, after @ ..] = tail
            && o.is_word("order")
            && by.is_word("by")
        {
            let end = depth0(after, |t| t.is_word("limit")).unwrap_or(after.len());
            order_toks = after.get(..end).unwrap_or_default();
            if order_toks.is_empty() {
                return Ok(None);
            }
            tail = after.get(end..).unwrap_or_default();
        }
        if let [l, after @ ..] = tail
            && l.is_word("limit")
        {
            limit_toks = after;
            tail = &[];
        }
        if !tail.is_empty() {
            return Ok(None);
        }
        let Some(limit) = parse_limit(limit_toks) else {
            return Ok(None);
        };

        // Select list.
        let mut outputs = Vec::new();
        for (position, item) in split_top(list, ",").into_iter().enumerate() {
            if outputs.len() > MAX_ITEMS {
                return Ok(None);
            }
            // A bare `*` may only come first: anywhere else it is a syntax error.
            if position > 0 && item.first().is_some_and(|t| t.is_punct("*")) {
                return Ok(self.syntax_error(req, item.first()));
            }
            let star = match item {
                [star] => star.is_punct("*"),
                [q, dot, star] => {
                    is_name(q)
                        && dot.is_punct(".")
                        && star.is_punct("*")
                        && name_of(req, q).eq_ignore_ascii_case(&scope.written)
                }
                _ => false,
            };
            if star {
                for (i, c) in t.columns.iter().enumerate() {
                    outputs.push(Output {
                        name: c.name.as_str().to_owned(),
                        kind: OutputKind::Column(i),
                    });
                }
                continue;
            }
            let Some((expr, al)) = split_alias(item) else {
                return Ok(None);
            };
            let al = al.map(|a| alias_text(req, a));
            match self.output(req, &scope, expr, al) {
                Ok(o) => outputs.push(o),
                Err(Refused::Unhandled) => return Ok(None),
                Err(Refused::Column(c)) => return Ok(unknown_column(req, ex, t, &c, "field list")),
            }
        }
        if outputs.is_empty() || outputs.len() > MAX_ITEMS {
            return Ok(None);
        }
        let condition = match parse_where(req, self.variables, &scope, where_toks) {
            Ok(c) => c,
            Err(Refused::Unhandled) => return Ok(None),
            Err(Refused::Column(c)) => return Ok(unknown_column(req, ex, t, &c, "where clause")),
        };
        if let Some(p) = &t.partial
            && !self.complete(req, t, p, condition.as_ref())
        {
            return Ok(None);
        }
        let mut order = Vec::new();
        for key in split_top(order_toks, ",") {
            if order_toks.is_empty() || order.len() > MAX_ITEMS {
                break;
            }
            let (expr, descending) = match key {
                [rest @ .., d] if d.is_word("desc") => (rest, true),
                [rest @ .., a] if a.is_word("asc") => (rest, false),
                _ => (key, false),
            };
            // A position, or a name of the select list, which comes before the table's.
            let output = match expr {
                [n] if n.kind == TokenKind::Number => {
                    let Ok(n) = n.value.parse::<usize>() else {
                        return Ok(None);
                    };
                    let Some(o) = n.checked_sub(1).and_then(|n| outputs.get(n)) else {
                        return Ok(None);
                    };
                    Some(o)
                }
                [n] if is_name(n) => {
                    let name = name_of(req, n);
                    outputs.iter().find(|o| o.name.eq_ignore_ascii_case(&name))
                }
                _ => None,
            };
            let index = match output.map(|o| &o.kind) {
                Some(OutputKind::Column(i)) => *i,
                // Every row has the same value: nothing to order by.
                Some(OutputKind::Literal(..)) => continue,
                Some(_) => return Ok(None),
                None => match column_ref(req, &scope, expr) {
                    Ok(i) => i,
                    Err(Refused::Unhandled) => return Ok(None),
                    Err(Refused::Column(c)) => {
                        return Ok(unknown_column(req, ex, t, &c, "order clause"));
                    }
                },
            };
            order.push((index, descending));
        }

        // Evaluate.
        let aggregated = outputs.iter().any(|o| {
            matches!(
                o.kind,
                OutputKind::Count(_) | OutputKind::GroupConcat { .. }
            )
        });
        let indexed = index_used(t, aggregated, &outputs, condition.as_ref(), &order);
        let listed = rows_of(t, req, self.max_rows);
        let listing = catalog::listing_rows(self, req, t, listed).ok_or(Unknowable)?;
        if !listing.unknown.is_empty()
            && columns_read(&outputs, condition.as_ref(), &order)
                .iter()
                .any(|i| listing.unknown.contains(i))
        {
            return Err(Unknowable);
        }
        let mut rows = listing.rows;
        let mut coercions = Coercions::default();
        if let Some(c) = &condition {
            rows.retain(|r| c.holds(t, r, &mut coercions));
        }
        if let Some(e) = coercions.fatal.take() {
            return Ok(self.coercion_error(req, t, &e));
        }
        if indexed && !t.index_order.is_empty() {
            let keys: Vec<usize> = t
                .index_order
                .iter()
                .filter_map(|n| column_index(t, n))
                .collect();
            rows.sort_by(|a, b| {
                keys.iter()
                    .map(|&i| compare_bytes(a.get(i), b.get(i)))
                    .find(|o| *o != Ordering::Equal)
                    .unwrap_or(Ordering::Equal)
            });
        }
        if !order.is_empty() {
            rows.sort_by(|a, b| {
                for &(i, descending) in &order {
                    let o = compare_cells(t, i, a.get(i), b.get(i));
                    if o != Ordering::Equal {
                        return if descending { o.reverse() } else { o };
                    }
                }
                Ordering::Equal
            });
        }
        if aggregated
            && !outputs.iter().all(|o| {
                matches!(
                    o.kind,
                    OutputKind::Count(_) | OutputKind::GroupConcat { .. } | OutputKind::Literal(..)
                )
            })
        {
            return Ok(None);
        }
        let mut warnings = t.warnings;
        let found;
        let out_rows = if aggregated {
            let mut row = Vec::new();
            for o in &outputs {
                row.push(match &o.kind {
                    OutputKind::Count(column) => {
                        let n = rows
                            .iter()
                            .filter(|r| {
                                column.is_none_or(|i| !matches!(r.get(i), Some(Cell::Null) | None))
                            })
                            .count();
                        Cell::Value(n.to_string().into_bytes())
                    }
                    OutputKind::GroupConcat { args, separator } => {
                        let mut out = Vec::new();
                        let mut any = false;
                        for r in &rows {
                            if !crate::work::spend(concat_len(args, r)) {
                                return Ok(None);
                            }
                            let Some(v) = concat_args(args, r) else {
                                continue;
                            };
                            if any {
                                out.extend_from_slice(separator.as_bytes());
                            }
                            any = true;
                            out.extend_from_slice(&v);
                            if out.len() > ex.group_concat_max_len {
                                break;
                            }
                        }
                        if out.len() > ex.group_concat_max_len {
                            out.truncate(ex.group_concat_max_len);
                            warnings = warnings.saturating_add(1);
                        }
                        if any { Cell::Value(out) } else { Cell::Null }
                    }
                    OutputKind::Literal(_, cell) => cell.clone(),
                    _ => Cell::Null,
                });
            }
            found = 1;
            limit.apply(vec![row])
        } else {
            let mut projected: Vec<Vec<Cell>> = Vec::new();
            for r in &rows {
                let mut row = Vec::with_capacity(outputs.len());
                for o in &outputs {
                    // A client chooses both how many values a result has and how long a
                    // literal of its statement is: each is counted before it is copied.
                    let size = match &o.kind {
                        OutputKind::Column(i) => cell_len(r.get(*i)),
                        OutputKind::Concat(args) => concat_len(args, r),
                        OutputKind::Literal(_, cell) => cell_len(Some(cell)),
                        _ => 0,
                    };
                    if !crate::work::spend(size.saturating_add(1)) {
                        return Ok(None);
                    }
                    row.push(match &o.kind {
                        OutputKind::Column(i) => r.get(*i).cloned().unwrap_or(Cell::Null),
                        OutputKind::Concat(args) => {
                            concat_args(args, r).map_or(Cell::Null, Cell::Value)
                        }
                        OutputKind::Literal(_, cell) => cell.clone(),
                        _ => Cell::Null,
                    });
                }
                projected.push(row);
            }
            if distinct {
                let mut seen = BTreeSet::new();
                projected.retain(|r| {
                    seen.insert(
                        r.iter()
                            .map(|c| match c {
                                Cell::Null => None,
                                Cell::Value(v) => Some(v.clone()),
                            })
                            .collect::<Vec<_>>(),
                    )
                });
            }
            found = projected.len();
            limit.apply(projected)
        };

        let s = subst(req, out_rows.len());
        let Some(columns) = outputs
            .iter()
            .map(|o| self.output_def(&scope, ex, &s, o))
            .collect::<Option<Vec<_>>>()
        else {
            return Ok(None);
        };
        let found = if calc_rows { found } else { out_rows.len() };
        let mut r = StatementResult::with_rows(&format!("table:{}", t.id), columns, out_rows);
        r.status_add = if indexed {
            t.status_add & !status::NO_INDEX_USED
        } else {
            t.status_add
        };
        let (mut notes, counted) = self.coercion_notes(req, t, &coercions);
        warnings = warnings.saturating_add(counted);
        if calc_rows {
            warnings = warnings.saturating_add(1);
            if let Some(catalog) = self.catalog {
                notes.extend(catalog::note_of(
                    catalog,
                    req,
                    catalog::NoteLevel::Warning,
                    "calc_found_rows_deprecated",
                    &[],
                ));
            }
        }
        r.warnings = warnings;
        r.effects
            .push(Effect::FoundRows(u64::try_from(found).unwrap_or(u64::MAX)));
        if !notes.is_empty() {
            r.effects.push(Effect::Notes(notes));
        }
        Ok(Some(r))
    }

    fn output_def(
        &self,
        scope: &Scope<'_>,
        ex: &Expressions,
        s: &Subst<'_>,
        o: &Output,
    ) -> Option<crate::codec::ColumnDef> {
        let t = scope.table;
        Some(match &o.kind {
            OutputKind::Column(i) => {
                let spec = t.columns.get(*i)?;
                let mut d = column_def(spec, s, Some(&o.name));
                d.table.clone_from(&scope.written);
                d
            }
            OutputKind::Literal(def, _) => {
                let mut d = (**def).clone();
                d.name.clone_from(&o.name);
                d
            }
            OutputKind::Count(_) => column_def(&ex.count, s, Some(&o.name)),
            OutputKind::GroupConcat { args, .. } => {
                let binary = args.iter().any(|a| {
                    matches!(a, Arg::Column(i)
                        if t.columns.get(*i).is_some_and(|c| c.flags & column_flags::BINARY != 0))
                });
                let spec = match &ex.group_concat_binary {
                    Some(b) if binary => b,
                    _ => &ex.group_concat,
                };
                column_def(spec, s, Some(&o.name))
            }
            OutputKind::Concat(args) => {
                let mut d = column_def(&ex.concat, s, Some(&o.name));
                let mut length = 0u64;
                for a in args {
                    length = length.saturating_add(match a {
                        Arg::Literal(v) => {
                            u64::try_from(String::from_utf8_lossy(v).chars().count())
                                .unwrap_or(u64::MAX)
                                .saturating_mul(4)
                        }
                        Arg::Column(i) => {
                            let c = t.columns.get(*i)?;
                            d.flags |= c.flags & column_flags::BINARY;
                            u64::from(c.length)
                        }
                    });
                }
                d.length = u32::try_from(length).unwrap_or(u32::MAX);
                d
            }
        })
    }

    fn output(
        &self,
        req: &QueryRequest<'_>,
        scope: &Scope<'_>,
        expr: &[Token],
        alias: Option<String>,
    ) -> Result<Output, Refused> {
        let written = || raw_text(req, expr).ok_or(Refused::Unhandled);
        if let Some(ex) = self.expressions
            && let Some((def, cell)) = literal(ex, &subst(req, 1), expr, &written()?)
        {
            let name = alias.unwrap_or_else(|| def.name.clone());
            return Ok(Output {
                name,
                kind: OutputKind::Literal(Box::new(def), cell),
            });
        }
        if let [f, open, inner @ .., close] = expr
            && open.is_punct("(")
            && close.is_punct(")")
        {
            let name = match &alias {
                Some(a) => a.clone(),
                None => written()?,
            };
            if f.is_word("count") {
                let column = match inner {
                    [star] if star.is_punct("*") => None,
                    [n] if n.kind == TokenKind::Number => None,
                    _ => Some(column_ref(req, scope, inner)?),
                };
                return Ok(Output {
                    name,
                    kind: OutputKind::Count(column),
                });
            }
            if f.is_word("group_concat") {
                let (inner, separator) = match inner {
                    [rest @ .., s, v] if s.is_word("separator") && v.kind == TokenKind::String => {
                        (rest, v.value.clone())
                    }
                    _ => (inner, ",".to_owned()),
                };
                let mut args = Vec::new();
                for part in split_top(inner, ",") {
                    args.push(argument(req, scope, part, 0)?);
                }
                if args.is_empty() || args.len() > MAX_ITEMS || separator.len() > 64 {
                    return Err(Refused::Unhandled);
                }
                return Ok(Output {
                    name,
                    kind: OutputKind::GroupConcat {
                        args: flatten(args),
                        separator,
                    },
                });
            }
            if f.is_word("concat") {
                let mut args = Vec::new();
                for part in split_top(inner, ",") {
                    args.push(argument(req, scope, part, 0)?);
                }
                if args.is_empty() || args.len() > MAX_ITEMS {
                    return Err(Refused::Unhandled);
                }
                return Ok(Output {
                    name,
                    kind: OutputKind::Concat(flatten(args)),
                });
            }
            return Err(Refused::Unhandled);
        }
        let i = column_ref(req, scope, expr)?;
        let column = scope.table.columns.get(i).ok_or(Refused::Unhandled)?;
        let name = match alias {
            Some(a) => a,
            None if scope.table.names == ColumnNames::Defined => column.name.as_str().to_owned(),
            None => expr
                .last()
                .map(|t| name_of(req, t))
                .ok_or(Refused::Unhandled)?,
        };
        Ok(Output {
            name,
            kind: OutputKind::Column(i),
        })
    }
}

/// Whether such a query is answered from an index, so that the status does not say
/// Whether one key of a table of the session holds every column read. Its primary key's
/// columns (`index_order`) are part of every key.
fn covered(t: &TableSpec, outputs: &[Output]) -> bool {
    let named = |i: usize, key: &String| {
        t.columns
            .get(i)
            .is_some_and(|c| key.eq_ignore_ascii_case(c.name.as_str()))
    };
    let within = |key: Option<&String>| {
        outputs.iter().all(|o| match o.kind {
            OutputKind::Column(i) => {
                t.index_order.iter().any(|p| named(i, p)) || key.is_some_and(|k| named(i, k))
            }
            OutputKind::Literal(..) => true,
            _ => false,
        })
    };
    !t.indexed.is_empty() && (within(None) || t.indexed.iter().any(|k| within(Some(k))))
}

/// `no_index_used`: a condition that reads by index, an aggregate over indexed columns only,
/// an order that starts with an indexed column, or (covering tables) only indexed columns
/// without condition.
fn index_used(
    t: &TableSpec,
    aggregated: bool,
    outputs: &[Output],
    condition: Option<&Condition>,
    order: &[(usize, bool)],
) -> bool {
    // A table of the session without a key is read whole, unless nothing can match.
    if t.id == "session" && t.indexed.is_empty() {
        return matches!(
            condition,
            Some(Condition::Constant {
                value: false,
                folds: true
            })
        );
    }
    let indexed = |i: usize| {
        t.columns.get(i).is_some_and(|c| {
            t.indexed
                .iter()
                .any(|n| n.eq_ignore_ascii_case(c.name.as_str()))
        })
    };
    let only_indexed = || {
        outputs.iter().all(|o| match &o.kind {
            OutputKind::Count(None) => true,
            OutputKind::Count(Some(i)) => indexed(*i),
            OutputKind::Literal(..) => true,
            OutputKind::GroupConcat { args, .. } => args.iter().all(|a| match a {
                Arg::Column(i) => indexed(*i),
                Arg::Literal(_) => true,
            }),
            _ => false,
        })
    };
    // A condition that always holds is as none.
    let condition = condition.filter(|c| {
        !matches!(
            c,
            Condition::Constant {
                value: true,
                folds: true
            }
        )
    });
    if let Some(c) = condition {
        let mut read = BTreeSet::new();
        c.columns(&mut read);
        return c.uses(&indexed)
            || (aggregated && read.iter().all(|&i| indexed(i)) && only_indexed());
    }
    if aggregated {
        // `performance_schema` has no index to count from: it reads every row.
        return t.schema != "performance_schema" && only_indexed();
    }
    if t.id == "session" && order.is_empty() {
        return covered(t, outputs);
    }
    if order.first().is_some_and(|o| indexed(o.0)) {
        return true;
    }
    order.is_empty()
        && t.covering
        && outputs.iter().all(|o| match o.kind {
            OutputKind::Column(i) => indexed(i),
            OutputKind::Literal(..) => true,
            _ => false,
        })
}

/// Byte order of two cells, `NULL` first.
fn compare_bytes(a: Option<&Cell>, b: Option<&Cell>) -> Ordering {
    let value = |c: Option<&Cell>| match c {
        Some(Cell::Value(v)) => Some(v.clone()),
        _ => None,
    };
    value(a).cmp(&value(b))
}

/// Column and value of a string, number, `NULL` or boolean literal.
fn literal(
    ex: &Expressions,
    s: &Subst<'_>,
    expr: &[Token],
    written: &str,
) -> Option<(crate::codec::ColumnDef, Cell)> {
    let number = |t: &Token| t.kind == TokenKind::Number && !t.value.contains(['e', 'E']);
    Some(match expr {
        // Adjacent strings are one; the column is named after the first.
        [first, ..] if expr.iter().all(|t| t.kind == TokenKind::String) => {
            let value: String = expr.iter().map(|t| t.value.as_str()).collect();
            let mut d = column_def(&ex.string, s, Some(&first.value));
            d.length = u32_of(value.chars().count().saturating_mul(4));
            (d, Cell::Value(value.into_bytes()))
        }
        [t] if number(t) => number_literal(ex, s, &t.value, false, &t.value)?,
        [sign, t] if (sign.is_punct("-") || sign.is_punct("+")) && number(t) => {
            let negative = sign.is_punct("-");
            // `+1` is named `1`, `- 1` as written.
            let name = if negative { written } else { &t.value };
            number_literal(ex, s, &t.value, negative, name)?
        }
        [t] if t.is_word("null") => (column_def(&ex.null, s, Some("NULL")), Cell::Null),
        [t] if t.is_word("true") || t.is_word("false") => (
            column_def(&ex.boolean, s, Some(written)),
            Cell::Value(if t.is_word("true") { "1" } else { "0" }.into()),
        ),
        _ => return None,
    })
}

/// A number literal: the value is printed without the zeros that do not count, the length
/// follows the digits as written.
fn number_literal(
    ex: &Expressions,
    s: &Subst<'_>,
    digits: &str,
    negative: bool,
    name: &str,
) -> Option<(crate::codec::ColumnDef, Cell)> {
    let (integer, fraction) = digits
        .split_once('.')
        .map_or((digits, None), |(i, f)| (i, Some(f)));
    let count = digits.bytes().filter(u8::is_ascii_digit).count();
    let integer = integer.trim_start_matches('0');
    let integer = if integer.is_empty() { "0" } else { integer };
    let fraction = fraction.unwrap_or_default();
    let zero = integer == "0" && fraction.bytes().all(|b| b == b'0');
    let sign = if negative && !zero { "-" } else { "" };
    let text = if fraction.is_empty() {
        format!("{sign}{integer}")
    } else {
        format!("{sign}{integer}.{fraction}")
    };
    let d = if digits.contains('.') {
        let mut d = column_def(&ex.decimal, s, Some(name));
        let point = usize::from(!fraction.is_empty());
        d.length = u32_of(count.saturating_add(1).saturating_add(point));
        d.decimals = u8::try_from(fraction.len()).unwrap_or(30).min(30);
        d
    } else {
        // Past `BIGINT` the type changes; only the unsigned range is known.
        match text.parse::<i64>() {
            Ok(_) => {
                let mut d = column_def(&ex.integer, s, Some(name));
                d.length = u32_of(count.saturating_add(1));
                d
            }
            Err(_) if !negative && integer.parse::<u64>().is_ok() => {
                let mut d = column_def(&ex.integer, s, Some(name));
                d.length = u32_of(count);
                d.flags |= column_flags::UNSIGNED;
                d
            }
            Err(_) => return None,
        }
    };
    Some((d, Cell::Value(text.into_bytes())))
}

/// Integer literals joined by `+`, `-` and `*`: the value, and the length of the column as
/// MySQL derives it from the operands' (a literal is its digits and one more, a sum the longer
/// operand and one more, a product both together less one). `None` for anything else, a
/// single literal and a value outside `BIGINT`.
fn arithmetic(expr: &[Token]) -> Option<(i64, usize)> {
    // The tokenizer keeps a run of operator characters together (`1+-1`).
    let mut symbols = Vec::new();
    for t in expr {
        if t.kind == TokenKind::Number {
            symbols.push(Symbol::Number(&t.value));
        } else if matches!(t.kind, TokenKind::Operator | TokenKind::Punct) {
            for c in t.value.chars() {
                symbols.push(match c {
                    '+' => Symbol::Plus,
                    '-' => Symbol::Minus,
                    '*' => Symbol::Times,
                    _ => return None,
                });
            }
        } else {
            return None;
        }
        if symbols.len() > MAX_ARITHMETIC_SYMBOLS {
            return None;
        }
    }
    let mut at = 0usize;
    let mut operators = 0usize;
    let factor = |at: &mut usize| -> Option<(i64, usize)> {
        let negative = matches!(symbols.get(*at), Some(Symbol::Minus));
        if matches!(symbols.get(*at), Some(Symbol::Minus | Symbol::Plus)) {
            *at = at.checked_add(1)?;
        }
        let Some(Symbol::Number(digits)) = symbols.get(*at) else {
            return None;
        };
        *at = at.checked_add(1)?;
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let value: i64 = digits.parse().ok()?;
        let value = if negative {
            value.checked_neg()?
        } else {
            value
        };
        Some((value, digits.len().checked_add(1)?))
    };
    let term = |at: &mut usize, operators: &mut usize| -> Option<(i64, usize)> {
        let (mut value, mut length) = factor(at)?;
        while matches!(symbols.get(*at), Some(Symbol::Times)) {
            *at = at.checked_add(1)?;
            *operators = operators.checked_add(1)?;
            let (v, l) = factor(at)?;
            value = value.checked_mul(v)?;
            length = length.checked_add(l)?.checked_sub(1)?;
        }
        Some((value, length))
    };
    let (mut value, mut length) = term(&mut at, &mut operators)?;
    while let Some(op @ (Symbol::Plus | Symbol::Minus)) = symbols.get(at) {
        at = at.checked_add(1)?;
        operators = operators.checked_add(1)?;
        let (v, l) = term(&mut at, &mut operators)?;
        value = match op {
            Symbol::Plus => value.checked_add(v)?,
            _ => value.checked_sub(v)?,
        };
        length = length.max(l).checked_add(1)?;
    }
    (at == symbols.len() && operators > 0).then_some((value, length))
}

/// Longest arithmetic expression evaluated, in numbers and operators.
const MAX_ARITHMETIC_SYMBOLS: usize = 64;

#[derive(Clone, Copy)]
enum Symbol<'a> {
    Number(&'a str),
    Plus,
    Minus,
    Times,
}

fn u32_of(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn subst<'a>(req: &'a QueryRequest<'a>, rows: usize) -> Subst<'a> {
    Subst {
        req,
        captures: &[],
        rows,
    }
}

pub(crate) fn error_out(req: &QueryRequest<'_>, e: &ErrorRef, vars: &[(&str, &str)]) -> ErrorOut {
    let s = subst(req, 0);
    match e {
        ErrorRef::Key { key, vars: own } => ErrorOut::Persona {
            key: key.clone(),
            vars: own
                .iter()
                .map(|(k, v)| (k.clone(), s.render(v)))
                .chain(vars.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())))
                .collect(),
        },
        ErrorRef::Inline {
            code,
            state,
            message,
        } => ErrorOut::Fields {
            code: *code,
            state: state.clone(),
            // `{db}`, `{table}`, `{column}` and `{clause}` are the caller's; the values are
            // not read as templates again.
            message: message.render(&|n, a| {
                vars.iter()
                    .find(|(k, _)| *k == n)
                    .map(|(_, v)| (*v).to_owned())
                    .or_else(|| s.resolve(n, a))
            }),
        },
    }
}

fn unknown_column(
    req: &QueryRequest<'_>,
    ex: &Expressions,
    t: &TableSpec,
    column: &str,
    clause: &str,
) -> Option<StatementResult> {
    let e = ex.unknown_column.as_ref()?;
    let mut r = StatementResult::named(&format!("table:{}", t.id));
    let column: String = column.chars().take(128).collect();
    r.error = Some(error_out(
        req,
        e,
        &[("column", &column), ("clause", clause)],
    ));
    Some(r)
}

pub(crate) enum Refused {
    /// Outside the grammar.
    Unhandled,
    /// A column the table does not have (the name as written).
    Column(String),
}

struct Scope<'a> {
    table: &'a TableSpec,
    /// Alias, else the table name as written.
    written: String,
    /// Schema the query resolved to.
    schema: String,
}

enum Arg {
    Column(usize),
    Literal(Vec<u8>),
}

enum OutputKind {
    Column(usize),
    Count(Option<usize>),
    GroupConcat { args: Vec<Arg>, separator: String },
    Concat(Vec<Arg>),
    Literal(Box<crate::codec::ColumnDef>, Cell),
}

struct Output {
    name: String,
    kind: OutputKind,
}

fn flatten(args: Vec<Vec<Arg>>) -> Vec<Arg> {
    args.into_iter().flatten().collect()
}

/// A `CONCAT` argument: a column, a string or hexadecimal literal, or a nested `CONCAT`.
fn argument(
    req: &QueryRequest<'_>,
    scope: &Scope<'_>,
    toks: &[Token],
    depth: usize,
) -> Result<Vec<Arg>, Refused> {
    if depth > MAX_DEPTH {
        return Err(Refused::Unhandled);
    }
    match toks {
        [t] if t.kind == TokenKind::String => Ok(vec![Arg::Literal(t.value.clone().into_bytes())]),
        [t] if t.kind == TokenKind::Hex => crate::sqltok::decode_hex(&t.value)
            .map(|b| vec![Arg::Literal(b)])
            .ok_or(Refused::Unhandled),
        [f, open, inner @ .., close]
            if f.is_word("concat") && open.is_punct("(") && close.is_punct(")") =>
        {
            let mut out = Vec::new();
            for part in split_top(inner, ",") {
                out.extend(argument(req, scope, part, depth + 1)?);
                if out.len() > MAX_ITEMS {
                    return Err(Refused::Unhandled);
                }
            }
            Ok(out)
        }
        _ => Ok(vec![Arg::Column(column_ref(req, scope, toks)?)]),
    }
}

fn cell_len(cell: Option<&Cell>) -> usize {
    match cell {
        Some(Cell::Value(v)) => v.len(),
        _ => 0,
    }
}

/// What [`concat_args`] would read of this row.
fn concat_len(args: &[Arg], row: &[Cell]) -> usize {
    args.iter().fold(0usize, |n, a| {
        n.saturating_add(match a {
            Arg::Literal(v) => v.len(),
            Arg::Column(i) => cell_len(row.get(*i)),
        })
    })
}

fn concat_args(args: &[Arg], row: &[Cell]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for a in args {
        match a {
            Arg::Literal(v) => out.extend_from_slice(v),
            Arg::Column(i) => match row.get(*i) {
                Some(Cell::Value(v)) => out.extend_from_slice(v),
                _ => return None,
            },
        }
        if out.len() > 1 << 20 {
            return None;
        }
    }
    Some(out)
}

/// `[[schema.]table.]column`.
/// Reserved words an expression may consist of: unquoted, none names a column.
const NOT_COLUMNS: [&str; 16] = [
    "null",
    "true",
    "false",
    "default",
    "current_user",
    "current_date",
    "current_time",
    "current_timestamp",
    "localtime",
    "localtimestamp",
    "utc_date",
    "utc_time",
    "utc_timestamp",
    "case",
    "exists",
    "not",
];

fn column_ref(req: &QueryRequest<'_>, scope: &Scope<'_>, toks: &[Token]) -> Result<usize, Refused> {
    let (qualifier, schema, column) = match toks {
        [c] if is_name(c) => (None, None, c),
        [t, dot, c] if is_name(t) && dot.is_punct(".") && is_name(c) => (Some(t), None, c),
        [s, d1, t, d2, c]
            if is_name(s) && d1.is_punct(".") && is_name(t) && d2.is_punct(".") && is_name(c) =>
        {
            (Some(t), Some(s), c)
        }
        _ => return Err(Refused::Unhandled),
    };
    if column.kind == TokenKind::Word && NOT_COLUMNS.iter().any(|w| column.is_word(w)) {
        return Err(Refused::Unhandled);
    }
    let written = name_of(req, column);
    let refused = || {
        let mut parts = Vec::new();
        parts.extend(schema.map(|t| name_of(req, t)));
        parts.extend(qualifier.map(|t| name_of(req, t)));
        parts.push(written.clone());
        Refused::Column(parts.join("."))
    };
    if let Some(q) = qualifier
        && !name_of(req, q).eq_ignore_ascii_case(&scope.written)
    {
        return Err(refused());
    }
    if let Some(s) = schema
        && !name_of(req, s).eq_ignore_ascii_case(&scope.schema)
    {
        return Err(refused());
    }
    // A keyword that is not a column (`user()`, `current_user`) is not a reference.
    column_index(scope.table, &written).ok_or_else(refused)
}

fn column_index(t: &TableSpec, name: &str) -> Option<usize> {
    t.columns
        .iter()
        .position(|c| c.name.as_str().eq_ignore_ascii_case(name))
}

fn is_name(t: &Token) -> bool {
    matches!(t.kind, TokenKind::Word | TokenKind::QuotedIdent)
}

/// An identifier as written (a quoted one without its quotes).
fn name_of(req: &QueryRequest<'_>, t: &Token) -> String {
    match t.kind {
        TokenKind::Word => req.statement.text_of(t).to_owned(),
        _ => t.value.clone(),
    }
}

fn alias_text(req: &QueryRequest<'_>, t: &Token) -> String {
    name_of(req, t)
}

/// The source text of consecutive tokens.
fn raw_text(req: &QueryRequest<'_>, toks: &[Token]) -> Option<String> {
    let (a, b) = (toks.first()?, toks.last()?);
    req.statement
        .raw
        .get(a.span.start..b.span.end)
        .map(str::to_owned)
}

/// The statement without its terminating `;`.
pub(crate) fn statement_tokens(toks: &[Token]) -> &[Token] {
    match toks.last() {
        Some(t) if t.is_punct(";") => toks.get(..toks.len() - 1).unwrap_or_default(),
        _ => toks,
    }
}

/// Position of the first token outside parentheses that `is` accepts.
fn depth0(toks: &[Token], is: impl Fn(&Token) -> bool) -> Option<usize> {
    let mut depth = 0usize;
    for (i, t) in toks.iter().enumerate() {
        if t.is_punct("(") {
            depth += 1;
        } else if t.is_punct(")") {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && is(t) {
            return Some(i);
        }
    }
    None
}

/// Splits on `sep` outside parentheses.
fn split_top<'a>(toks: &'a [Token], sep: &str) -> Vec<&'a [Token]> {
    if toks.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, t) in toks.iter().enumerate() {
        if t.is_punct("(") {
            depth += 1;
        } else if t.is_punct(")") {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && t.is_punct(sep) {
            out.push(toks.get(start..i).unwrap_or_default());
            start = i + 1;
            if out.len() > MAX_ITEMS {
                return out;
            }
        }
    }
    out.push(toks.get(start..).unwrap_or_default());
    out
}

/// Splits `expr [AS] alias`.
fn split_alias(item: &[Token]) -> Option<(&[Token], Option<&Token>)> {
    let aliasable = |t: &Token| {
        matches!(
            t.kind,
            TokenKind::Word | TokenKind::QuotedIdent | TokenKind::String
        )
    };
    match item {
        [] => None,
        [rest @ .., kw, a] if kw.is_word("as") && aliasable(a) && !rest.is_empty() => {
            Some((rest, Some(a)))
        }
        [.., prev, a]
            if aliasable(a)
                && !(a.kind == TokenKind::String && prev.kind == TokenKind::String)
                && !["null", "true", "false", "end"]
                    .iter()
                    .any(|w| a.is_word(w))
                && (prev.is_punct(")")
                    || matches!(
                        prev.kind,
                        TokenKind::Word
                            | TokenKind::QuotedIdent
                            | TokenKind::Variable
                            | TokenKind::Number
                            | TokenKind::String
                    )) =>
        {
            Some((item.get(..item.len() - 1)?, Some(a)))
        }
        _ => Some((item, None)),
    }
}

/// The rows of a table rendered for this request.
pub(crate) fn rows_of(t: &TableSpec, req: &QueryRequest<'_>, max_rows: usize) -> Vec<Vec<Cell>> {
    if t.rows_from != RowSource::Recorded {
        let global = t.rows_from == RowSource::GlobalVariables;
        return req
            .session
            .variables
            .iter()
            .filter(|(key, _)| !(global && req.session.session_only.contains(*key)))
            .take(max_rows)
            .map(|(key, (name, value))| {
                let value = if global {
                    req.session.global_value(key).unwrap_or(value)
                } else {
                    value
                };
                vec![
                    Cell::Value(name.as_bytes().to_vec()),
                    Cell::Value(value.as_bytes().to_vec()),
                ]
            })
            .collect();
    }
    let s = subst(req, t.rows.len());
    let mut rows = Vec::new();
    for row in t.rows.iter().take(max_rows) {
        let cells: Vec<Cell> = row
            .iter()
            .map(|v| v.as_ref().map_or(Cell::Null, |v| value_cell(v, &s)))
            .collect();
        // Each row built costs its cells and their bytes.
        let bytes: usize = cells
            .iter()
            .map(|c| match c {
                Cell::Null => 0,
                Cell::Value(v) => v.len(),
            })
            .sum();
        if !crate::work::spend(cells.len().saturating_add(bytes)) {
            break;
        }
        rows.push(cells);
    }
    rows
}

fn value_cell(v: &ValueSpec, s: &Subst<'_>) -> Cell {
    match v {
        ValueSpec::Text(t) => Cell::Value(t.clone().into_bytes()),
        ValueSpec::Form(ValueForm::Hex(h)) => Cell::Value(hex::decode(h).unwrap_or_default()),
        ValueSpec::Form(ValueForm::Template(t)) => Cell::Value(s.render(t).into_bytes()),
    }
}

struct Limit {
    offset: usize,
    count: usize,
}

impl Limit {
    fn apply(&self, rows: Vec<Vec<Cell>>) -> Vec<Vec<Cell>> {
        rows.into_iter()
            .skip(self.offset)
            .take(self.count)
            .collect()
    }
}

/// `n`, `offset, n` or `n OFFSET offset`; `None`: not a limit.
fn parse_limit(toks: &[Token]) -> Option<Limit> {
    let number = |t: &Token| -> Option<usize> {
        (t.kind == TokenKind::Number).then(|| t.value.parse::<u64>().ok())??;
        t.value
            .parse::<u64>()
            .ok()
            .map(|v| usize::try_from(v).unwrap_or(usize::MAX))
    };
    Some(match toks {
        [] => Limit {
            offset: 0,
            count: usize::MAX,
        },
        [n] => Limit {
            offset: 0,
            count: number(n)?,
        },
        [o, c, n] if c.is_punct(",") => Limit {
            offset: number(o)?,
            count: number(n)?,
        },
        [n, k, o] if k.is_word("offset") => Limit {
            offset: number(o)?,
            count: number(n)?,
        },
        _ => return None,
    })
}

#[derive(Debug)]
enum Condition {
    Or(Vec<Condition>),
    And(Vec<Condition>),
    Compare {
        column: usize,
        op: Op,
        value: Operand,
    },
    Like {
        column: usize,
        pattern: String,
        negated: bool,
    },
    In {
        column: usize,
        values: Vec<Operand>,
        negated: bool,
    },
    Null {
        column: usize,
        negated: bool,
    },
    /// A condition of literals only. The reference folds one of a single type away (and
    /// reports no full scan for it); one that mixes a number and a string it does not.
    Constant {
        value: bool,
        folds: bool,
    },
}

/// A literal compared with a column.
#[derive(Clone, Debug)]
struct Operand {
    text: String,
    number: bool,
    /// The value is `NULL` (a variable never set): no comparison with it holds.
    null: bool,
}

impl Operand {
    fn of(text: String, number: bool) -> Self {
        Operand {
            text,
            number,
            null: false,
        }
    }

    fn null() -> Self {
        Operand {
            text: String::new(),
            number: false,
            null: true,
        }
    }

    /// The value behind a minus sign; only a number takes one here.
    fn negated(self) -> Option<Self> {
        if !self.number || self.null {
            return None;
        }
        let text = match self.text.strip_prefix('-') {
            Some(rest) => rest.to_owned(),
            None => format!("-{}", self.text),
        };
        Some(Operand::of(text, true))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Op {
    fn accepts(self, o: Ordering) -> bool {
        match self {
            Op::Eq => o == Ordering::Equal,
            Op::Ne => o != Ordering::Equal,
            Op::Lt => o == Ordering::Less,
            Op::Le => o != Ordering::Greater,
            Op::Gt => o == Ordering::Greater,
            Op::Ge => o != Ordering::Less,
        }
    }
}

/// A literal the server refuses.
#[derive(Debug)]
enum Fatal {
    /// Not a date or time.
    Datetime(String),
    /// A comparison whose outcome is not known here.
    Unknown,
}

/// Implicit conversions a condition made: once for a literal, once per row for a column's
/// value.
#[derive(Default)]
struct Coercions {
    literals: BTreeSet<(u8, String, usize)>,
    rows: Vec<(String, usize)>,
    row_count: usize,
    fatal: Option<Fatal>,
}

const NOT_A_NUMBER: u8 = 0;
const NOT_A_DATE: u8 = 1;
/// Conversions of column values that are kept for the diagnostics area.
const MAX_ROW_WARNINGS: usize = 64;

impl Coercions {
    fn literal(&mut self, kind: u8, value: &str, column: usize) {
        self.literals.insert((kind, value.to_owned(), column));
    }

    fn row(&mut self, value: &str, column: usize) {
        self.row_count = self.row_count.saturating_add(1);
        if self.rows.len() < MAX_ROW_WARNINGS {
            self.rows.push((value.to_owned(), column));
        }
    }

    fn count(&self) -> usize {
        self.literals.len().saturating_add(self.row_count)
    }

    /// Error keys with value and column name.
    fn warnings(&self, t: &TableSpec) -> Vec<(&'static str, String, String)> {
        let name = |i: usize| {
            t.columns
                .get(i)
                .map(|c| c.name.as_str().to_owned())
                .unwrap_or_default()
        };
        let key = |k: u8| {
            if k == NOT_A_DATE {
                "incorrect_datetime"
            } else {
                "truncated_double"
            }
        };
        self.literals
            .iter()
            .map(|(k, v, c)| (key(*k), v.clone(), name(*c)))
            .chain(
                self.rows
                    .iter()
                    .map(|(v, c)| ("truncated_double", v.clone(), name(*c))),
            )
            .collect()
    }
}

/// A string as the server converts it to a number: the longest numeric prefix, and whether
/// anything else was left over.
fn to_number(s: &str) -> (f64, bool) {
    let s = s.trim_start();
    // The empty string is read as zero without a warning.
    if s.is_empty() {
        return (0.0, false);
    }
    let b = s.as_bytes();
    let digit = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    let mut end = usize::from(matches!(b.first(), Some(b'+' | b'-')));
    let start = end;
    while digit(end) {
        end += 1;
    }
    if b.get(end) == Some(&b'.') {
        end += 1;
        while digit(end) {
            end += 1;
        }
    }
    if end == start || (end == start + 1 && b.get(start) == Some(&b'.')) {
        return (0.0, true);
    }
    if matches!(b.get(end), Some(b'e' | b'E')) {
        let sign = usize::from(matches!(b.get(end + 1), Some(b'+' | b'-')));
        if digit(end + 1 + sign) {
            end += 1 + sign;
            while digit(end) {
                end += 1;
            }
        }
    }
    let value = s
        .get(..end)
        .and_then(|n| n.parse::<f64>().ok())
        .unwrap_or(0.0);
    let rest = s.get(end..).unwrap_or_default();
    (value, !rest.trim_end().is_empty())
}

fn temporal(t: &TableSpec, column: usize) -> bool {
    t.columns
        .get(column)
        .is_some_and(|c| matches!(c.type_name.as_str(), "datetime" | "timestamp" | "date"))
}

impl Condition {
    /// Whether the reference reads by index, so that its status does not say
    /// `no_index_used`: a comparison, `IN` or `IS NULL` on an indexed column in every branch.
    fn uses(&self, indexed: &dyn Fn(usize) -> bool) -> bool {
        match self {
            Condition::And(v) => v.iter().any(|c| c.uses(indexed)),
            Condition::Or(v) => !v.is_empty() && v.iter().all(|c| c.uses(indexed)),
            Condition::Compare { column, .. } | Condition::In { column, .. } => indexed(*column),
            Condition::Null { column, negated } => !*negated && indexed(*column),
            Condition::Like { .. } => false,
            // An impossible condition reads nothing; one that always holds is dropped, and
            // the statement then reads the whole table.
            Condition::Constant { value, folds } => *folds && !*value,
        }
    }

    /// Columns the condition reads.
    fn columns(&self, out: &mut BTreeSet<usize>) {
        match self {
            Condition::And(v) | Condition::Or(v) => v.iter().for_each(|c| c.columns(out)),
            Condition::Compare { column, .. }
            | Condition::In { column, .. }
            | Condition::Null { column, .. }
            | Condition::Like { column, .. } => {
                out.insert(*column);
            }
            Condition::Constant { .. } => {}
        }
    }

    /// Removes constants that decide or do not matter.
    fn fold(self) -> Condition {
        let constant = |value| Condition::Constant { value, folds: true };
        match self {
            Condition::And(v) | Condition::Or(v) if v.is_empty() => constant(true),
            Condition::And(v) => {
                let mut out = Vec::new();
                for c in v.into_iter().map(Condition::fold) {
                    match c {
                        Condition::Constant {
                            value: false,
                            folds: true,
                        } => return constant(false),
                        Condition::Constant {
                            value: true,
                            folds: true,
                        } => {}
                        c => out.push(c),
                    }
                }
                match out.len() {
                    0 => constant(true),
                    1 => out.pop().unwrap_or_else(|| constant(true)),
                    _ => Condition::And(out),
                }
            }
            Condition::Or(v) => {
                let mut out = Vec::new();
                for c in v.into_iter().map(Condition::fold) {
                    match c {
                        Condition::Constant {
                            value: true,
                            folds: true,
                        } => return constant(true),
                        Condition::Constant {
                            value: false,
                            folds: true,
                        } => {}
                        c => out.push(c),
                    }
                }
                match out.len() {
                    0 => constant(false),
                    1 => out.pop().unwrap_or_else(|| constant(false)),
                    _ => Condition::Or(out),
                }
            }
            c => c,
        }
    }

    fn holds(&self, t: &TableSpec, row: &[Cell], notes: &mut Coercions) -> bool {
        // A test reads the row's value and what it is compared with: conditions times rows
        // times length, all counted.
        let read = match self {
            Condition::Compare { column, value, .. } => {
                cell_len(row.get(*column)).saturating_add(value.text.len())
            }
            Condition::In { column, .. } => cell_len(row.get(*column)),
            _ => 0,
        };
        if !crate::work::spend(read.saturating_add(1)) {
            return false;
        }
        match self {
            Condition::Or(v) => v.iter().any(|c| c.holds(t, row, notes)),
            Condition::And(v) => v.iter().all(|c| c.holds(t, row, notes)),
            Condition::Constant { value, .. } => *value,
            Condition::Null { column, negated } => {
                matches!(row.get(*column), Some(Cell::Null) | None) != *negated
            }
            Condition::Compare { column, op, value } => {
                let Some(Cell::Value(v)) = row.get(*column) else {
                    return false;
                };
                compare_operand(t, *column, &String::from_utf8_lossy(v), value, notes)
                    .is_some_and(|o| op.accepts(o))
            }
            Condition::Like {
                column,
                pattern,
                negated,
            } => {
                let Some(Cell::Value(v)) = row.get(*column) else {
                    return false;
                };
                let v = String::from_utf8_lossy(v);
                like_match(pattern, &v, ignores_case(t, *column)) != *negated
            }
            Condition::In {
                column,
                values,
                negated,
            } => {
                let Some(Cell::Value(v)) = row.get(*column) else {
                    return false;
                };
                let v = String::from_utf8_lossy(v);
                // `x NOT IN (…, NULL)` is never true.
                if *negated && values.iter().any(|x| x.null) {
                    return false;
                }
                values.iter().any(|x| {
                    crate::work::spend(v.len().saturating_add(x.text.len()))
                        && compare_operand(t, *column, &v, x, notes) == Some(Ordering::Equal)
                }) != *negated
            }
        }
    }

    /// Every row the condition accepts has one of `values` in `column`.
    fn restricted_to(&self, column: usize, values: &[String]) -> bool {
        let known = |v: &Operand| values.contains(&v.text);
        match self {
            Condition::And(v) => v.iter().any(|c| c.restricted_to(column, values)),
            Condition::Or(v) => !v.is_empty() && v.iter().all(|c| c.restricted_to(column, values)),
            Condition::Compare {
                column: c,
                op: Op::Eq,
                value,
            } => *c == column && known(value),
            Condition::In {
                column: c,
                values: v,
                negated: false,
            } => *c == column && v.iter().all(known),
            Condition::Constant { value, .. } => !*value,
            _ => false,
        }
    }

    /// The values `column` is restricted to, when every accepted row has one of a list.
    fn values_of(&self, column: usize) -> Option<Vec<String>> {
        match self {
            Condition::And(v) => v.iter().find_map(|c| c.values_of(column)),
            Condition::Or(v) => {
                let mut out = Vec::new();
                for c in v {
                    out.extend(c.values_of(column)?);
                    if out.len() > MAX_IN {
                        return None;
                    }
                }
                (!v.is_empty()).then_some(out)
            }
            Condition::Compare {
                column: c,
                op: Op::Eq,
                value,
            } if *c == column => Some(vec![value.text.clone()]),
            Condition::In {
                column: c,
                values,
                negated: false,
            } if *c == column => Some(values.iter().map(|v| v.text.clone()).collect()),
            _ => None,
        }
    }
}

/// How a column's value stands to a literal, with the conversions the server makes.
fn compare_operand(
    t: &TableSpec,
    column: usize,
    value: &str,
    literal: &Operand,
    notes: &mut Coercions,
) -> Option<Ordering> {
    if literal.null {
        return None;
    }
    let order = |a: f64, b: f64| a.partial_cmp(&b).unwrap_or(Ordering::Equal);
    if numeric(t, column) {
        let (x, _) = to_number(value);
        let (y, left_over) = to_number(&literal.text);
        if left_over {
            notes.literal(NOT_A_NUMBER, &literal.text, column);
        }
        return Some(order(x, y));
    }
    if temporal(t, column) {
        if literal.number {
            notes.fatal = Some(Fatal::Unknown);
            return None;
        }
        let Some(of_row) = catalog::parse_datetime(value) else {
            notes.fatal = Some(Fatal::Unknown);
            return None;
        };
        return match catalog::parse_datetime(&literal.text) {
            Some(wanted) => Some(of_row.cmp(&wanted)),
            // A bare number is converted to the zero date, with a warning.
            None if !literal.text.is_empty()
                && literal.text.bytes().all(|b| b.is_ascii_digit()) =>
            {
                notes.literal(NOT_A_DATE, &literal.text, column);
                Some(Ordering::Greater)
            }
            None => {
                notes.fatal = Some(Fatal::Datetime(literal.text.clone()));
                None
            }
        };
    }
    if literal.number {
        let (x, left_over) = to_number(value);
        if left_over {
            notes.row(value, column);
        }
        let (y, _) = to_number(&literal.text);
        return Some(order(x, y));
    }
    Some(if ignores_case(t, column) {
        value.to_lowercase().cmp(&literal.text.to_lowercase())
    } else {
        value.cmp(&literal.text)
    })
}

/// Character columns without the `BINARY` flag compare without regard to case.
fn ignores_case(t: &TableSpec, column: usize) -> bool {
    t.columns
        .get(column)
        .is_some_and(|c| c.flags & column_flags::BINARY == 0)
}

fn numeric(t: &TableSpec, column: usize) -> bool {
    t.columns
        .get(column)
        .is_some_and(|c| numeric_type(&c.type_name))
}

/// Whether a protocol type name is one of the numbers.
fn numeric_type(name: &str) -> bool {
    matches!(
        name,
        "tiny"
            | "short"
            | "long"
            | "longlong"
            | "int24"
            | "float"
            | "double"
            | "newdecimal"
            | "decimal"
    )
}

/// The order of two values of one column, as `ORDER BY` sorts them.
fn compare_text(t: &TableSpec, column: usize, a: &str, b: &str) -> Ordering {
    if numeric(t, column)
        && let (Ok(x), Ok(y)) = (a.trim().parse::<f64>(), b.trim().parse::<f64>())
    {
        return x.partial_cmp(&y).unwrap_or(Ordering::Equal);
    }
    if ignores_case(t, column) {
        a.to_lowercase().cmp(&b.to_lowercase())
    } else {
        a.cmp(b)
    }
}

fn compare_cells(t: &TableSpec, column: usize, a: Option<&Cell>, b: Option<&Cell>) -> Ordering {
    match (a, b) {
        (Some(Cell::Value(x)), Some(Cell::Value(y))) => compare_text(
            t,
            column,
            &String::from_utf8_lossy(x),
            &String::from_utf8_lossy(y),
        ),
        (Some(Cell::Value(_)), _) => Ordering::Greater,
        (_, Some(Cell::Value(_))) => Ordering::Less,
        _ => Ordering::Equal,
    }
}

/// Parses a `WHERE` clause (`AND`/`OR`, parentheses, comparisons with literals and
/// variables).
fn parse_where(
    req: &QueryRequest<'_>,
    variables: Option<&SelectVariables>,
    scope: &Scope<'_>,
    toks: &[Token],
) -> Result<Option<Condition>, Refused> {
    if toks.is_empty() {
        return Ok(None);
    }
    let mut p = Parser {
        req,
        variables,
        scope,
        toks,
        at: 0,
        count: 0,
    };
    let c = p.or(0)?;
    if p.at != toks.len() {
        return Err(Refused::Unhandled);
    }
    Ok(Some(c.fold()))
}

struct Parser<'a> {
    req: &'a QueryRequest<'a>,
    variables: Option<&'a SelectVariables>,
    scope: &'a Scope<'a>,
    toks: &'a [Token],
    at: usize,
    count: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Token> {
        self.toks.get(self.at)
    }

    fn eat(&mut self, is: impl Fn(&Token) -> bool) -> bool {
        let found = self.peek().is_some_and(is);
        if found {
            self.at += 1;
        }
        found
    }

    fn or(&mut self, depth: usize) -> Result<Condition, Refused> {
        let mut v = vec![self.and(depth)?];
        while self.eat(|t| t.is_word("or") || t.is_punct("||")) {
            v.push(self.and(depth)?);
        }
        Ok(if v.len() == 1 {
            v.pop().ok_or(Refused::Unhandled)?
        } else {
            Condition::Or(v)
        })
    }

    fn and(&mut self, depth: usize) -> Result<Condition, Refused> {
        let mut v = vec![self.primary(depth)?];
        while self.eat(|t| t.is_word("and") || t.is_punct("&&")) {
            v.push(self.primary(depth)?);
        }
        Ok(if v.len() == 1 {
            v.pop().ok_or(Refused::Unhandled)?
        } else {
            Condition::And(v)
        })
    }

    fn operator(&mut self) -> Option<Op> {
        let op = match self.peek() {
            Some(t) if t.is_punct("=") => Op::Eq,
            Some(t) if t.is_punct("!=") || t.is_punct("<>") => Op::Ne,
            Some(t) if t.is_punct("<") => Op::Lt,
            Some(t) if t.is_punct("<=") => Op::Le,
            Some(t) if t.is_punct(">") => Op::Gt,
            Some(t) if t.is_punct(">=") => Op::Ge,
            _ => return None,
        };
        self.at += 1;
        Some(op)
    }

    /// `1`, `TRUE`, `1=1`, `'a'='a'`.
    fn constant(&mut self) -> Result<Option<Condition>, Refused> {
        let is_constant = |t: &Token| {
            matches!(t.kind, TokenKind::Number | TokenKind::String)
                || t.is_word("true")
                || t.is_word("false")
        };
        let signed = |at: usize| {
            self.toks
                .get(at)
                .is_some_and(|t| t.is_punct("-") || t.is_punct("+"))
                && self
                    .toks
                    .get(at + 1)
                    .is_some_and(|t| t.kind == TokenKind::Number)
        };
        if !self.peek().is_some_and(is_constant) && !signed(self.at) {
            return Ok(None);
        }
        let operand = |p: &mut Self| -> Result<Operand, Refused> {
            let negative = p.sign();
            let t = p
                .peek()
                .filter(|t| is_constant(t))
                .ok_or(Refused::Unhandled)?;
            let out = match t.kind {
                TokenKind::Number => Operand::of(t.value.clone(), true),
                TokenKind::String => Operand::of(t.value.clone(), false),
                _ => Operand::of(if t.value == "true" { "1" } else { "0" }.into(), true),
            };
            p.at += 1;
            match negative {
                Some(true) => out.negated().ok_or(Refused::Unhandled),
                Some(false) if !out.number => Err(Refused::Unhandled),
                _ => Ok(out),
            }
        };
        let left = operand(self)?;
        let number = |o: &Operand| {
            let (v, left_over) = to_number(&o.text);
            if left_over {
                Err(Refused::Unhandled)
            } else {
                Ok(v)
            }
        };
        let Some(op) = self.operator() else {
            return Ok(Some(Condition::Constant {
                value: number(&left)? != 0.0,
                folds: left.number,
            }));
        };
        let right = operand(self)?;
        let order = if left.number || right.number {
            number(&left)?
                .partial_cmp(&number(&right)?)
                .unwrap_or(Ordering::Equal)
        } else {
            left.text.to_lowercase().cmp(&right.text.to_lowercase())
        };
        Ok(Some(Condition::Constant {
            value: op.accepts(order),
            folds: left.number == right.number,
        }))
    }

    fn primary(&mut self, depth: usize) -> Result<Condition, Refused> {
        if depth > MAX_DEPTH {
            return Err(Refused::Unhandled);
        }
        self.count += 1;
        if self.count > MAX_CONDITIONS {
            return Err(Refused::Unhandled);
        }
        if self.eat(|t| t.is_punct("(")) {
            let c = self.or(depth + 1)?;
            if !self.eat(|t| t.is_punct(")")) {
                return Err(Refused::Unhandled);
            }
            return Ok(c);
        }
        if let Some(c) = self.constant()? {
            return Ok(c);
        }
        // The column, up to the operator.
        let start = self.at;
        while self.peek().is_some_and(|t| is_name(t) || t.is_punct("."))
            && !self.peek().is_some_and(|t| {
                t.is_word("like") || t.is_word("in") || t.is_word("is") || t.is_word("not")
            })
        {
            self.at += 1;
        }
        let toks = self.toks.get(start..self.at).ok_or(Refused::Unhandled)?;
        let column = column_ref(self.req, self.scope, toks)?;
        let negated = self.eat(|t| t.is_word("not"));
        if self.eat(|t| t.is_word("like")) {
            let value = self.literal()?;
            if value.null {
                return Ok(Condition::Compare {
                    column,
                    op: Op::Eq,
                    value,
                });
            }
            let pattern = value.text;
            if pattern.chars().count() > MAX_LIKE {
                return Err(Refused::Unhandled);
            }
            return Ok(Condition::Like {
                column,
                pattern,
                negated,
            });
        }
        if self.eat(|t| t.is_word("in")) {
            if !self.eat(|t| t.is_punct("(")) {
                return Err(Refused::Unhandled);
            }
            let mut values = Vec::new();
            loop {
                values.push(self.literal()?);
                if values.len() > MAX_IN {
                    return Err(Refused::Unhandled);
                }
                if !self.eat(|t| t.is_punct(",")) {
                    break;
                }
            }
            if !self.eat(|t| t.is_punct(")")) {
                return Err(Refused::Unhandled);
            }
            return Ok(Condition::In {
                column,
                values,
                negated,
            });
        }
        if negated {
            return Err(Refused::Unhandled);
        }
        if self.eat(|t| t.is_word("is")) {
            let negated = self.eat(|t| t.is_word("not"));
            if !self.eat(|t| t.is_word("null")) {
                return Err(Refused::Unhandled);
            }
            return Ok(Condition::Null { column, negated });
        }
        let op = self.operator().ok_or(Refused::Unhandled)?;
        let value = self.literal()?;
        Ok(Condition::Compare { column, op, value })
    }

    /// Takes a `-` or `+`: whether it was a minus.
    fn sign(&mut self) -> Option<bool> {
        let negative = match self.peek() {
            Some(t) if t.is_punct("-") => true,
            Some(t) if t.is_punct("+") => false,
            _ => return None,
        };
        self.at += 1;
        Some(negative)
    }

    /// The value a column is compared with: a string or a number, a number with a sign, a
    /// user or system variable, `database()` or `schema()`.
    fn literal(&mut self) -> Result<Operand, Refused> {
        let sign = self.sign();
        let value = self.unsigned()?;
        match sign {
            Some(true) => value.negated().ok_or(Refused::Unhandled),
            Some(false) if !value.number => Err(Refused::Unhandled),
            _ => Ok(value),
        }
    }

    fn unsigned(&mut self) -> Result<Operand, Refused> {
        let t = self.peek().ok_or(Refused::Unhandled)?;
        match t.kind {
            TokenKind::String | TokenKind::Number => {
                let v = Operand::of(t.value.clone(), t.kind == TokenKind::Number);
                self.at += 1;
                Ok(v)
            }
            TokenKind::Variable if t.value.starts_with("@@") => {
                let layout = self
                    .variables
                    .and_then(|spec| variable_layout(spec, self.req, &t.value))
                    .and_then(Result::ok)
                    .ok_or(Refused::Unhandled)?;
                self.at += 1;
                Ok(match layout.cell {
                    Cell::Null => Operand::null(),
                    Cell::Value(v) => Operand::of(
                        String::from_utf8(v).map_err(|_| Refused::Unhandled)?,
                        numeric_type(&layout.column.type_name),
                    ),
                })
            }
            TokenKind::Variable => {
                let name = t.value.strip_prefix('@').ok_or(Refused::Unhandled)?;
                let value = catalog::user_variable(self.req, name);
                self.at += 1;
                Ok(match value {
                    catalog::Literal::Null => Operand::null(),
                    catalog::Literal::Number(n) => Operand::of(n, true),
                    catalog::Literal::Text(t) => Operand::of(t, false),
                    catalog::Literal::Binary(b) => {
                        Operand::of(String::from_utf8(b).map_err(|_| Refused::Unhandled)?, false)
                    }
                    _ => return Err(Refused::Unhandled),
                })
            }
            // No comparison with `NULL` holds, `NOT IN (…, NULL)` included.
            TokenKind::Word if t.is_word("null") => {
                self.at += 1;
                Ok(Operand::null())
            }
            TokenKind::Word if t.value == "database" || t.value == "schema" => {
                let call = self.toks.get(self.at + 1).is_some_and(|t| t.is_punct("("))
                    && self.toks.get(self.at + 2).is_some_and(|t| t.is_punct(")"));
                if !call {
                    return Err(Refused::Unhandled);
                }
                self.at += 3;
                Ok(Operand::of(
                    self.req.session.database.clone().unwrap_or_default(),
                    false,
                ))
            }
            _ => Err(Refused::Unhandled),
        }
    }
}

/// `'…'` escapes of a `LIKE` pattern as the statement wrote it: `\'` and `''` are a quote,
/// `\\` a backslash, `\%` and `\_` stay.
fn unescape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(n @ ('%' | '_')) => {
                    out.push('\\');
                    out.push(n);
                }
                Some(n) => out.push(n),
                None => out.push('\\'),
            },
            '\'' if chars.peek() == Some(&'\'') => {
                chars.next();
                out.push('\'');
            }
            _ => out.push(c),
        }
    }
    out
}

/// SQL `LIKE` with `%`, `_` and `\` escapes.
pub(crate) fn like_match(pattern: &str, text: &str, ignore_case: bool) -> bool {
    let fold = |s: &str| -> Vec<char> {
        if ignore_case {
            s.to_lowercase().chars().collect()
        } else {
            s.chars().collect()
        }
    };
    // Folding reads both.
    if !crate::work::spend(pattern.len().saturating_add(text.len())) {
        return false;
    }
    let p = fold(pattern);
    let t = fold(text);
    // Iterative matcher with backtracking on the last `%`. Its steps grow with the product of
    // the two lengths: each is counted.
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if !crate::work::spend(1) {
            return false;
        }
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
