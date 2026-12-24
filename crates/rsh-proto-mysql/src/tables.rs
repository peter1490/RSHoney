//! Answers from recorded tables: what a reference answered for a table (or a `SHOW`
//! statement), generalised to other column lists, filters, orders and limits, and to select
//! lists of known functions and literals (`rsh-mysql-exchanges/1`: `tables`, `shows`,
//! `expressions`).
//!
//! This is not a SQL engine. The grammar is deliberately small and strict: anything outside it
//! is "not handled", so the statement falls through to the next rule (and in the end to the
//! persona's miss answer). Work is bounded by the descriptor's row counts and by the limits in
//! this module.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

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
}

/// The rows recorded cover only these values of one column.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Partial {
    /// Column name.
    pub column: String,
    /// Values whose rows are all recorded.
    pub values: Vec<String>,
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
}

impl Recorded<'_> {
    /// Answers `req` from a `SHOW` rule, a recorded table or a list of expressions.
    pub(crate) fn answer(&self, req: &QueryRequest<'_>) -> Option<StatementResult> {
        let toks = statement_tokens(&req.statement.tokens);
        let first = toks.first()?;
        if first.ident_eq("select") {
            return self.select(req, toks.get(1..)?);
        }
        if ["show", "describe", "desc", "explain"]
            .iter()
            .any(|w| first.ident_eq(w))
        {
            return self.show(req);
        }
        None
    }

    fn table_by_id(&self, id: &str, req: &QueryRequest<'_>) -> Option<&TableSpec> {
        self.tables
            .iter()
            .find(|t| t.id == id && when_holds(&t.when, req))
    }

    fn show(&self, req: &QueryRequest<'_>) -> Option<StatementResult> {
        let raw = req.statement.raw.trim().trim_end_matches(';').trim_end();
        if raw.len() > MAX_SHOW_STATEMENT {
            return None;
        }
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
                        if spec.like_ignore_case {
                            like_match(&pattern.to_lowercase(), &v.to_lowercase())
                        } else {
                            like_match(pattern, &v)
                        }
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

    fn select(&self, req: &QueryRequest<'_>, toks: &[Token]) -> Option<StatementResult> {
        let mut toks = toks;
        let mut distinct = false;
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
            } else if t.is_word("distinct") {
                distinct = true;
            } else {
                break;
            }
            toks = toks.get(1..)?;
        }
        let from = depth0(toks, |t| t.is_word("from"));
        let Some(from) = from else {
            return self.expression_list(req, toks);
        };
        let list = toks.get(..from)?;
        let rest = toks.get(from + 1..)?;
        if rest.len() == 1 && rest.first().is_some_and(|t| t.is_word("dual")) {
            return self.expression_list(req, list);
        }
        self.table_select(req, list, rest, distinct)
    }

    /// `SELECT f(), 1, 'a', @@v …` without a table.
    fn expression_list(&self, req: &QueryRequest<'_>, toks: &[Token]) -> Option<StatementResult> {
        let ex = self.expressions?;
        let toks = match toks {
            [rest @ .., l, n] if l.is_word("limit") && n.kind == TokenKind::Number => rest,
            _ => toks,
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
        let mut r = StatementResult::with_rows("expressions", columns, vec![row]);
        r.warnings = warnings;
        if delay_ms > 0 {
            r.effects.push(Effect::Delay(delay_ms.min(ex.max_delay_ms)));
        }
        Some(r)
    }

    fn table_select(
        &self,
        req: &QueryRequest<'_>,
        list: &[Token],
        rest: &[Token],
        distinct: bool,
    ) -> Option<StatementResult> {
        let ex = self.expressions?;
        // FROM [schema.]name [[AS] alias]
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
        let tail = rest.get(used..)?;
        let schema_name = match &schema {
            Some(s) => s.clone(),
            None => req.session.database.clone()?,
        };
        let t = self.tables.iter().find(|t| {
            let same = |a: &str, b: &str| {
                if t.schema == "information_schema" {
                    a.eq_ignore_ascii_case(b)
                } else {
                    a == b
                }
            };
            !t.schema.is_empty()
                && same(&t.schema, &schema_name)
                && same(&t.name, &name)
                && when_holds(&t.when, req)
        })?;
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
            where_toks = after.get(..end)?;
            if where_toks.is_empty() {
                return None;
            }
            tail = after.get(end..)?;
        }
        if let [o, by, after @ ..] = tail
            && o.is_word("order")
            && by.is_word("by")
        {
            let end = depth0(after, |t| t.is_word("limit")).unwrap_or(after.len());
            order_toks = after.get(..end)?;
            if order_toks.is_empty() {
                return None;
            }
            tail = after.get(end..)?;
        }
        if let [l, after @ ..] = tail
            && l.is_word("limit")
        {
            limit_toks = after;
            tail = &[];
        }
        if !tail.is_empty() {
            return None;
        }
        let limit = parse_limit(limit_toks)?;

        // Select list.
        let mut outputs = Vec::new();
        for item in split_top(list, ",") {
            if outputs.len() > MAX_ITEMS {
                return None;
            }
            if let [star] = item
                && star.is_punct("*")
            {
                for (i, c) in t.columns.iter().enumerate() {
                    outputs.push(Output {
                        name: c.name.as_str().to_owned(),
                        kind: OutputKind::Column(i),
                    });
                }
                continue;
            }
            let (expr, al) = split_alias(item)?;
            let al = al.map(|a| alias_text(req, a));
            match self.output(req, &scope, expr, al) {
                Ok(o) => outputs.push(o),
                Err(Refused::Unhandled) => return None,
                Err(Refused::Column(c)) => return unknown_column(req, ex, t, &c, "field list"),
            }
        }
        if outputs.is_empty() || outputs.len() > MAX_ITEMS {
            return None;
        }
        let condition = match parse_where(req, &scope, where_toks) {
            Ok(c) => c,
            Err(Refused::Unhandled) => return None,
            Err(Refused::Column(c)) => return unknown_column(req, ex, t, &c, "where clause"),
        };
        if let Some(p) = &t.partial {
            let i = column_index(t, &p.column)?;
            if !condition
                .as_ref()
                .is_some_and(|c| c.restricted_to(i, &p.values))
            {
                return None;
            }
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
                    let n: usize = n.value.parse().ok()?;
                    Some(outputs.get(n.checked_sub(1)?)?)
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
                Some(_) => return None,
                None => match column_ref(req, &scope, expr) {
                    Ok(i) => i,
                    Err(Refused::Unhandled) => return None,
                    Err(Refused::Column(c)) => {
                        return unknown_column(req, ex, t, &c, "order clause");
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
        let mut rows = rows_of(t, req, self.max_rows);
        if let Some(c) = &condition {
            rows.retain(|r| c.holds(t, r));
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
            return None;
        }
        let mut warnings = t.warnings;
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
            limit.apply(vec![row])
        } else {
            let mut projected: Vec<Vec<Cell>> = rows
                .iter()
                .map(|r| {
                    outputs
                        .iter()
                        .map(|o| match &o.kind {
                            OutputKind::Column(i) => r.get(*i).cloned().unwrap_or(Cell::Null),
                            OutputKind::Concat(args) => {
                                concat_args(args, r).map_or(Cell::Null, Cell::Value)
                            }
                            OutputKind::Literal(_, cell) => cell.clone(),
                            _ => Cell::Null,
                        })
                        .collect()
                })
                .collect();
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
            limit.apply(projected)
        };

        let s = subst(req, out_rows.len());
        let columns = outputs
            .iter()
            .map(|o| self.output_def(&scope, ex, &s, o))
            .collect::<Option<Vec<_>>>()?;
        let mut r = StatementResult::with_rows(&format!("table:{}", t.id), columns, out_rows);
        r.status_add = if indexed {
            t.status_add & !status::NO_INDEX_USED
        } else {
            t.status_add
        };
        r.warnings = warnings;
        Some(r)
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
/// `no_index_used`: an aggregate over indexed columns, a condition on an indexed column, an
/// order that starts with one, or (covering tables) only indexed columns without condition.
fn index_used(
    t: &TableSpec,
    aggregated: bool,
    outputs: &[Output],
    condition: Option<&Condition>,
    order: &[(usize, bool)],
) -> bool {
    let indexed = |i: usize| {
        t.columns.get(i).is_some_and(|c| {
            t.indexed
                .iter()
                .any(|n| n.eq_ignore_ascii_case(c.name.as_str()))
        })
    };
    if let Some(c) = condition {
        return c.uses(&indexed);
    }
    if aggregated {
        return outputs.iter().all(|o| match &o.kind {
            OutputKind::Count(None) => true,
            OutputKind::Count(Some(i)) => indexed(*i),
            OutputKind::Literal(..) => true,
            OutputKind::GroupConcat { args, .. } => args.iter().all(|a| match a {
                Arg::Column(i) => indexed(*i),
                Arg::Literal(_) => true,
            }),
            _ => false,
        });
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
        [t] if t.kind == TokenKind::String => {
            let mut d = column_def(&ex.string, s, Some(&t.value));
            d.length = u32_of(t.value.chars().count().saturating_mul(4));
            (d, Cell::Value(t.value.clone().into_bytes()))
        }
        [t] if number(t) => number_literal(ex, s, &t.value, false)?,
        [sign, t] if (sign.is_punct("-") || sign.is_punct("+")) && number(t) => {
            number_literal(ex, s, &t.value, sign.is_punct("-"))?
        }
        [t] if t.is_word("null") => (column_def(&ex.null, s, Some("NULL")), Cell::Null),
        [t] if t.is_word("true") || t.is_word("false") => (
            column_def(&ex.boolean, s, Some(written)),
            Cell::Value(if t.is_word("true") { "1" } else { "0" }.into()),
        ),
        _ => return None,
    })
}

fn number_literal(
    ex: &Expressions,
    s: &Subst<'_>,
    digits: &str,
    negative: bool,
) -> Option<(crate::codec::ColumnDef, Cell)> {
    let text = if negative {
        format!("-{digits}")
    } else {
        digits.to_owned()
    };
    let count = digits.bytes().filter(u8::is_ascii_digit).count();
    let d = if let Some((_, fraction)) = digits.split_once('.') {
        let mut d = column_def(&ex.decimal, s, Some(&text));
        d.length = u32_of(count.saturating_add(2));
        d.decimals = u8::try_from(fraction.len()).unwrap_or(30).min(30);
        d
    } else {
        let mut d = column_def(&ex.integer, s, Some(&text));
        d.length = u32_of(count.saturating_add(1));
        d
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

fn error_out(req: &QueryRequest<'_>, e: &ErrorRef, vars: &[(&str, &str)]) -> ErrorOut {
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

enum Refused {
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
fn statement_tokens(toks: &[Token]) -> &[Token] {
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
fn rows_of(t: &TableSpec, req: &QueryRequest<'_>, max_rows: usize) -> Vec<Vec<Cell>> {
    if t.rows_from == RowSource::SessionVariables {
        return req
            .session
            .variables
            .values()
            .take(max_rows)
            .map(|(name, value)| {
                vec![
                    Cell::Value(name.as_bytes().to_vec()),
                    Cell::Value(value.as_bytes().to_vec()),
                ]
            })
            .collect();
    }
    let s = subst(req, t.rows.len());
    t.rows
        .iter()
        .take(max_rows)
        .map(|row| {
            row.iter()
                .map(|v| v.as_ref().map_or(Cell::Null, |v| value_cell(v, &s)))
                .collect()
        })
        .collect()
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
        value: String,
    },
    Like {
        column: usize,
        pattern: String,
        negated: bool,
    },
    In {
        column: usize,
        values: Vec<String>,
        negated: bool,
    },
    Null {
        column: usize,
        negated: bool,
    },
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

impl Condition {
    /// Whether an index could narrow the rows: an equality or `IN` on an indexed column that
    /// every row has to satisfy.
    fn uses(&self, indexed: &dyn Fn(usize) -> bool) -> bool {
        match self {
            Condition::And(v) => v.iter().any(|c| c.uses(indexed)),
            Condition::Or(v) => !v.is_empty() && v.iter().all(|c| c.uses(indexed)),
            Condition::Compare { column, op, .. } => *op == Op::Eq && indexed(*column),
            Condition::In {
                column, negated, ..
            } => !*negated && indexed(*column),
            Condition::Like { .. } | Condition::Null { .. } => false,
        }
    }

    fn holds(&self, t: &TableSpec, row: &[Cell]) -> bool {
        match self {
            Condition::Or(v) => v.iter().any(|c| c.holds(t, row)),
            Condition::And(v) => v.iter().all(|c| c.holds(t, row)),
            Condition::Null { column, negated } => {
                matches!(row.get(*column), Some(Cell::Null) | None) != *negated
            }
            Condition::Compare { column, op, value } => {
                let Some(Cell::Value(v)) = row.get(*column) else {
                    return false;
                };
                let o = compare_text(t, *column, &String::from_utf8_lossy(v), value);
                match op {
                    Op::Eq => o == Ordering::Equal,
                    Op::Ne => o != Ordering::Equal,
                    Op::Lt => o == Ordering::Less,
                    Op::Le => o != Ordering::Greater,
                    Op::Gt => o == Ordering::Greater,
                    Op::Ge => o != Ordering::Less,
                }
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
                let found = if ignores_case(t, *column) {
                    like_match(&pattern.to_lowercase(), &v.to_lowercase())
                } else {
                    like_match(pattern, &v)
                };
                found != *negated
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
                values
                    .iter()
                    .any(|x| compare_text(t, *column, &v, x) == Ordering::Equal)
                    != *negated
            }
        }
    }

    /// Every row the condition accepts has one of `values` in `column`.
    fn restricted_to(&self, column: usize, values: &[String]) -> bool {
        let known = |v: &String| values.iter().any(|x| x == v);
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
            _ => false,
        }
    }
}

/// Character columns without the `BINARY` flag compare without regard to case.
fn ignores_case(t: &TableSpec, column: usize) -> bool {
    t.columns
        .get(column)
        .is_some_and(|c| c.flags & column_flags::BINARY == 0)
}

fn numeric(t: &TableSpec, column: usize) -> bool {
    t.columns.get(column).is_some_and(|c| {
        matches!(
            c.type_name.as_str(),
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
    })
}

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

/// Parses a `WHERE` clause (`AND`/`OR`, parentheses, comparisons with literals).
fn parse_where(
    req: &QueryRequest<'_>,
    scope: &Scope<'_>,
    toks: &[Token],
) -> Result<Option<Condition>, Refused> {
    if toks.is_empty() {
        return Ok(None);
    }
    let mut p = Parser {
        req,
        scope,
        toks,
        at: 0,
        count: 0,
    };
    let c = p.or(0)?;
    if p.at != toks.len() {
        return Err(Refused::Unhandled);
    }
    Ok(Some(c))
}

struct Parser<'a> {
    req: &'a QueryRequest<'a>,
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
            let pattern = self.literal()?;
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
        let op = match self.peek() {
            Some(t) if t.is_punct("=") => Op::Eq,
            Some(t) if t.is_punct("!=") || t.is_punct("<>") => Op::Ne,
            Some(t) if t.is_punct("<") => Op::Lt,
            Some(t) if t.is_punct("<=") => Op::Le,
            Some(t) if t.is_punct(">") => Op::Gt,
            Some(t) if t.is_punct(">=") => Op::Ge,
            _ => return Err(Refused::Unhandled),
        };
        self.at += 1;
        let value = self.literal()?;
        Ok(Condition::Compare { column, op, value })
    }

    /// A string or number, or `database()`, `schema()`.
    fn literal(&mut self) -> Result<String, Refused> {
        let t = self.peek().ok_or(Refused::Unhandled)?;
        match t.kind {
            TokenKind::String | TokenKind::Number => {
                let v = t.value.clone();
                self.at += 1;
                Ok(v)
            }
            TokenKind::Word if t.value == "database" || t.value == "schema" => {
                let call = self.toks.get(self.at + 1).is_some_and(|t| t.is_punct("("))
                    && self.toks.get(self.at + 2).is_some_and(|t| t.is_punct(")"));
                if !call {
                    return Err(Refused::Unhandled);
                }
                self.at += 3;
                Ok(self.req.session.database.clone().unwrap_or_default())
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

/// SQL `LIKE` with `%`, `_` and `\` escapes (case as given).
pub(crate) fn like_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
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
