//! Listings and structure the session's changes affect, the diagnostics area and table
//! maintenance. Where a listing is not affected, the recorded one answers.

use std::collections::BTreeSet;

use super::state::{NoteLevel, SessionColumn, TableState};
use super::value::{literal_template, parse_type};
use super::{Cursor, Cx, Handled, View};
use crate::responder::{Cell, ColumnSpec, QueryRequest, StatementResult};
use crate::sqltok::TokenKind;
use crate::tables::{Recorded, TableSpec, like_match};

/// What `SHOW COLUMNS` says of a column's keys. In a table without a primary key, the first
/// unique column that takes no `NULL` is shown as one.
fn column_key(c: &SessionColumn, all: &[SessionColumn]) -> &'static str {
    let stands_in = || {
        !all.iter().any(|o| o.primary)
            && all
                .iter()
                .find(|o| o.unique && !o.nullable)
                .is_some_and(|o| o.name == c.name)
    };
    if c.primary || c.unique && stands_in() {
        "PRI"
    } else if c.unique {
        "UNI"
    } else if c.multiple {
        "MUL"
    } else {
        ""
    }
}

/// What `SHOW COLUMNS` says under `Extra`.
fn extra(c: &SessionColumn) -> &'static str {
    let temporal = matches!(parse_type(&c.ty).0, "datetime" | "timestamp");
    if c.auto_increment {
        "auto_increment"
    } else if temporal && c.default.as_deref() == Some("CURRENT_TIMESTAMP") {
        "DEFAULT_GENERATED"
    } else {
        ""
    }
}

fn column(cx: &Cx<'_>, spec: &ColumnSpec, name: Option<String>) -> crate::codec::ColumnDef {
    crate::responder::column_def(
        spec,
        &crate::responder::Subst {
            req: cx.req,
            captures: &[],
            rows: 0,
        },
        name.as_deref(),
    )
}

fn value(s: &str) -> Cell {
    Cell::Value(s.as_bytes().to_vec())
}

fn rows_result(
    source: &str,
    columns: Vec<crate::codec::ColumnDef>,
    rows: Vec<Vec<Cell>>,
) -> StatementResult {
    StatementResult::with_rows(source, columns, rows)
}

/// Whether the session changed which tables a database holds.
fn tables_changed(cx: &Cx<'_>, database: &str) -> bool {
    let s = cx.req.session;
    s.created_databases.iter().any(|d| d == database)
        || s.catalog
            .tables
            .iter()
            .any(|t| t.database == database && (t.created || t.state == TableState::Dropped))
}

/// A table the session holds or dropped.
enum Held<'a> {
    Columns(&'a [SessionColumn]),
    /// Gone: the error a statement naming it gets.
    Gone(Box<Handled>),
    /// Held, but its structure is not known here.
    Unknown,
    /// The reference's own.
    Recorded,
}

fn held<'a>(cx: &Cx<'a>, database: &str, name: &str) -> Held<'a> {
    let session = cx.req.session;
    if !cx.database_exists(database) {
        return if cx.is_ignore_case(database) {
            Held::Recorded
        } else {
            Held::Gone(Box::new(cx.fail("unknown_database", &[("db", database)])))
        };
    }
    match session.catalog.table(database, name) {
        Some(t) => match &t.state {
            TableState::Data(d) => Held::Columns(&d.columns),
            TableState::Opaque => Held::Unknown,
            TableState::Dropped => Held::Gone(Box::new(
                cx.fail("no_such_table", &[("db", database), ("table", name)]),
            )),
        },
        None => Held::Recorded,
    }
}

/// A table a system database does not have is missing whoever asks.
fn system_missing(cx: &Cx<'_>, database: &str, name: &str) -> Option<Handled> {
    (cx.access().is_some()
        && cx.spec.system_databases.iter().any(|d| d == database)
        && !cx.is_ignore_case(database)
        && !cx.system_table_exists(database, name))
    .then(|| cx.fail("no_such_table", &[("db", database), ("table", name)]))
}

/// `[{FROM|IN} name]`.
fn from_name(cur: &mut Cursor<'_>) -> Option<Option<String>> {
    if cur.any(&["from", "in"]) {
        cur.ident().map(Some)
    } else {
        Some(None)
    }
}

/// `LIKE 'pattern'`; `Err` for a `WHERE`, `None` for anything else.
fn like_clause(cur: &mut Cursor<'_>) -> Option<Result<Option<String>, ()>> {
    if cur.done() {
        return Some(Ok(None));
    }
    if cur.word("where") {
        return Some(Err(()));
    }
    if !cur.word("like") {
        return None;
    }
    let t = cur.advance().filter(|t| t.kind == TokenKind::String)?;
    cur.done().then(|| Ok(Some(t.value.clone())))
}

pub(crate) fn show(cx: &Cx<'_>) -> Handled {
    let mut cur = cx.cursor();
    if !cur.word("show") {
        return Handled::No;
    }
    if cur.word("count") {
        return count(cx, cur);
    }
    if cur.word("warnings") {
        return diagnostics(cx, cur, false);
    }
    if cur.word("errors") {
        return diagnostics(cx, cur, true);
    }
    if cur.any(&["databases", "schemas"]) {
        return databases(cx, cur);
    }
    cur.word("extended");
    let full = cur.word("full");
    if cur.word("tables") {
        return tables(cx, cur, full);
    }
    if cur.any(&["columns", "fields"]) {
        return columns(cx, cur, full);
    }
    if cur.words(&["create", "table"]) {
        return structure(cx, cur, true);
    }
    if cur.any(&["index", "indexes", "keys"]) {
        if !cur.any(&["from", "in"]) {
            return Handled::No;
        }
        return structure(cx, cur, false);
    }
    if cur.words(&["table", "status"]) {
        let Some(database) = from_name(&mut cur) else {
            return Handled::No;
        };
        return match database.or_else(|| cx.req.session.database.clone()) {
            Some(d) if tables_changed(cx, &cx.canonical(&d)) => Handled::Miss,
            Some(_) => Handled::No,
            None => cx.no_database(),
        };
    }
    if cur.any(&["triggers", "events"]) {
        return match from_name(&mut cur) {
            Some(None) if cx.req.session.database.is_none() => cx.no_database(),
            _ => Handled::No,
        };
    }
    if cur.words(&["create", "database"]) {
        cur.words(&["if", "not", "exists"]);
        let Some(name) = cur.ident() else {
            return Handled::No;
        };
        let session = cx.req.session;
        if session.dropped_databases.contains(&name) && !cx.database_exists(&name) {
            return cx.fail("unknown_database", &[("db", &name)]);
        }
        if session.created_databases.contains(&name) {
            return Handled::Miss;
        }
    }
    Handled::No
}

/// `SHOW CREATE TABLE` (`definition`) and `SHOW INDEX`.
fn structure(cx: &Cx<'_>, mut cur: Cursor<'_>, definition: bool) -> Handled {
    let Some((database, name)) = cur.qualified() else {
        return Handled::No;
    };
    let Some(second) = from_name(&mut cur) else {
        return Handled::No;
    };
    let Some(database) = second
        .or(database)
        .or_else(|| cx.req.session.database.clone())
    else {
        return cx.no_database();
    };
    let database = cx.canonical(&database);
    // Without a privilege on it, a database is not said to be missing.
    if definition
        && cx.access().is_some()
        && !cx.database_exists(&database)
        && !cx.may_write(&database)
    {
        return cx.deny_table("SHOW", &name);
    }
    match held(cx, &database, &name) {
        Held::Gone(h) => *h,
        Held::Columns(_) if definition => create_statement(cx, &database, &name),
        Held::Columns(_) | Held::Unknown => Handled::Miss,
        // What `SHOW CREATE TABLE` is refused to is the rules' business.
        Held::Recorded if definition => Handled::No,
        Held::Recorded => system_missing(cx, &database, &name).unwrap_or(Handled::No),
    }
}

fn quoted(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

/// `SHOW CREATE TABLE` of a table the session created, written the way the server writes it.
fn create_statement(cx: &Cx<'_>, database: &str, name: &str) -> Handled {
    let Some(spec) = cx.spec.show_create_table.as_ref() else {
        return Handled::Miss;
    };
    let referring = cx
        .spec
        .foreign_keys
        .iter()
        .any(|fk| fk.database == database && fk.table == name);
    let data = match cx.req.session.catalog.table(database, name) {
        Some(t) if t.created && !referring => match &t.state {
            TableState::Data(d) if d.renderable => d,
            _ => return Handled::Miss,
        },
        _ => return Handled::Miss,
    };
    let mut lines: Vec<String> = data.columns.iter().map(column_line).collect();
    let primary: Vec<String> = data
        .columns
        .iter()
        .filter(|c| c.primary)
        .map(|c| quoted(&c.name))
        .collect();
    if !primary.is_empty() {
        lines.push(format!("  PRIMARY KEY ({})", primary.join(",")));
    }
    for c in data.columns.iter().filter(|c| c.unique) {
        let key = quoted(&c.name);
        lines.push(format!("  UNIQUE KEY {key} ({key})"));
    }
    let next = if data.next_auto > 1 {
        format!(" AUTO_INCREMENT={}", data.next_auto)
    } else {
        String::new()
    };
    let statement = format!(
        "CREATE TABLE {} (\n{}\n) {}",
        quoted(name),
        lines.join(",\n"),
        spec.options.replace("{auto_increment}", &next)
    );
    let columns = vec![
        column(cx, &spec.table, None),
        column(cx, &spec.statement, None),
    ];
    let rows = vec![vec![value(name), value(&statement)]];
    Handled::one(rows_result("catalog:show_create_table", columns, rows))
}

/// One column of a `CREATE TABLE` statement.
fn column_line(c: &SessionColumn) -> String {
    let base = parse_type(&c.ty).0;
    let unbounded = base.ends_with("text") || base.ends_with("blob") || base == "json";
    let mut line = format!("  {} {}", quoted(&c.name), c.ty);
    if !c.nullable {
        line.push_str(" NOT NULL");
    } else if base == "timestamp" {
        line.push_str(" NULL");
    }
    match &c.default {
        Some(d) if d == "CURRENT_TIMESTAMP" && matches!(base, "datetime" | "timestamp") => {
            line.push_str(" DEFAULT CURRENT_TIMESTAMP");
        }
        Some(d) => {
            let d = d.replace('\\', "\\\\").replace('\'', "''");
            line.push_str(&format!(" DEFAULT '{d}'"));
        }
        None if c.nullable && !unbounded && !c.auto_increment => line.push_str(" DEFAULT NULL"),
        None => {}
    }
    if c.auto_increment {
        line.push_str(" AUTO_INCREMENT");
    }
    line
}

fn databases(cx: &Cx<'_>, mut cur: Cursor<'_>) -> Handled {
    let Some(spec) = cx.spec.show_databases.as_ref() else {
        return Handled::No;
    };
    let Some(Ok(pattern)) = like_clause(&mut cur) else {
        return Handled::No;
    };
    let session = cx.req.session;
    let changed = !session.created_databases.is_empty() || !session.dropped_databases.is_empty();
    // With `character_set_results` NULL the columns keep their own character set.
    let plain = session
        .variable("character_set_results")
        .is_none_or(|v| !v.is_empty());
    let laid_out = if plain {
        &spec.column
    } else {
        match &spec.column_unconverted {
            Some(c) => c,
            None if changed => return Handled::Miss,
            None => return Handled::No,
        }
    };
    let listing = cx
        .recorded
        .tables
        .iter()
        .find(|t| t.id == spec.table && crate::responder::when_holds(&t.when, cx.req));
    let Some(listing) = listing else {
        return Handled::No;
    };
    let Some(at) = listing
        .columns
        .iter()
        .position(|c| c.org_name == spec.name_column || c.name.as_str() == spec.name_column)
    else {
        return Handled::No;
    };
    let mut names: Vec<String> = crate::tables::rows_of(listing, cx.req, cx.recorded.max_rows)
        .into_iter()
        .filter_map(|r| match r.into_iter().nth(at) {
            Some(Cell::Value(v)) => String::from_utf8(v).ok(),
            _ => None,
        })
        .filter(|n| !session.dropped_databases.contains(n))
        .collect();
    names.extend(
        session
            .created_databases
            .iter()
            .filter(|d| cx.may_write(d))
            .cloned(),
    );
    names.sort();
    names.dedup();
    let mut heading = column(cx, laid_out, None);
    if let Some(p) = &pattern {
        names.retain(|n| like_match(p, n, false));
        heading.name = format!("{} ({p})", heading.name);
        heading.org_name.clone_from(&heading.name);
    }
    let rows = names.iter().map(|n| vec![value(n)]).collect();
    let mut r = rows_result("catalog:show_databases", vec![heading], rows);
    r.status_add = spec.status_add;
    Handled::one(r)
}

fn tables(cx: &Cx<'_>, mut cur: Cursor<'_>, full: bool) -> Handled {
    let Some(spec) = cx.spec.show_tables.as_ref() else {
        return Handled::No;
    };
    let Some(written) = from_name(&mut cur) else {
        return Handled::No;
    };
    let Some(database) = written.or_else(|| cx.req.session.database.clone()) else {
        return cx.no_database();
    };
    let database = cx.canonical(&database);
    let session = cx.req.session;
    let dropped = session.dropped_databases.contains(&database) && !cx.database_exists(&database);
    if dropped {
        return cx.fail("unknown_database", &[("db", &database)]);
    }
    if !tables_changed(cx, &database) {
        return Handled::No;
    }
    let Some(clause) = like_clause(&mut cur) else {
        return Handled::No;
    };
    let Ok(pattern) = clause else {
        return Handled::Miss;
    };
    if !cx.database_exists(&database) {
        return Handled::No;
    }
    let id = if full { &spec.full } else { &spec.names };
    let Some(layout) = cx.recorded.table_by_id(id, cx.req) else {
        return Handled::Miss;
    };
    let mut names = cx.table_names(&database);
    let mut title = layout
        .columns
        .first()
        .map(|c| c.name.as_str().replace(&spec.database, &database))
        .unwrap_or_default();
    if let Some(p) = &pattern {
        let ignore_case = cx.is_ignore_case(&database);
        names.retain(|n| like_match(p, n, ignore_case));
        title = format!("{title} ({p})");
    }
    let mut columns = Vec::new();
    for (i, c) in layout.columns.iter().enumerate() {
        let mut c = c.clone();
        c.schema = literal_template(&c.schema.as_str().replace(&spec.database, &database));
        let mut def = column(cx, &c, (i == 0).then(|| title.clone()));
        if i == 0 {
            def.org_name.clone_from(&def.name);
        }
        columns.push(def);
    }
    let rows = names
        .iter()
        .map(|n| {
            let mut row = vec![value(n)];
            if full {
                row.push(value(&spec.table_type));
            }
            row
        })
        .collect();
    Handled::one(rows_result("catalog:show_tables", columns, rows))
}

fn describe_rows(cx: &Cx<'_>, data: &[SessionColumn]) -> Handled {
    let Some(spec) = cx.spec.show_tables.as_ref() else {
        return Handled::No;
    };
    let Some(layout) = cx.recorded.table_by_id(&spec.describe, cx.req) else {
        return Handled::Miss;
    };
    let columns: Vec<_> = layout.columns.iter().map(|c| column(cx, c, None)).collect();
    let rows = data
        .iter()
        .map(|c| {
            let key = column_key(c, data);
            vec![
                value(&c.name),
                value(&c.ty),
                value(if c.nullable { "YES" } else { "NO" }),
                value(key),
                c.default.as_deref().map_or(Cell::Null, value),
                value(extra(c)),
            ]
        })
        .collect();
    Handled::one(rows_result("catalog:describe", columns, rows))
}

fn columns(cx: &Cx<'_>, mut cur: Cursor<'_>, full: bool) -> Handled {
    if !cur.any(&["from", "in"]) {
        return Handled::No;
    }
    let Some((database, name)) = cur.qualified() else {
        return Handled::No;
    };
    let Some(second) = from_name(&mut cur) else {
        return Handled::No;
    };
    let Some(database) = second
        .or(database)
        .or_else(|| cx.req.session.database.clone())
    else {
        return cx.no_database();
    };
    let database = cx.canonical(&database);
    match held(cx, &database, &name) {
        Held::Gone(h) => *h,
        Held::Unknown => Handled::Miss,
        Held::Recorded => system_missing(cx, &database, &name).unwrap_or(Handled::No),
        Held::Columns(data) => {
            if full || !cur.done() {
                Handled::Miss
            } else {
                describe_rows(cx, data)
            }
        }
    }
}

pub(crate) fn describe(cx: &Cx<'_>) -> Handled {
    let mut cur = cx.cursor();
    if !cur.any(&["describe", "desc", "explain"]) {
        return Handled::No;
    }
    // A statement to explain, not a table.
    let other = [
        "select",
        "insert",
        "update",
        "delete",
        "replace",
        "format",
        "analyze",
        "for",
        "table",
        "extended",
        "partitions",
        "with",
    ];
    if cur
        .peek()
        .is_none_or(|t| other.iter().any(|w| t.is_word(w)))
    {
        return Handled::No;
    }
    let Some((database, name)) = cur.qualified() else {
        return Handled::No;
    };
    let Some(database) = database.or_else(|| cx.req.session.database.clone()) else {
        return cx.no_database();
    };
    let database = cx.canonical(&database);
    let column = !cur.done();
    match held(cx, &database, &name) {
        Held::Gone(h) => *h,
        Held::Unknown => Handled::Miss,
        Held::Columns(data) => {
            if column {
                Handled::Miss
            } else {
                describe_rows(cx, data)
            }
        }
        Held::Recorded => {
            if cx.access().is_none() {
                return Handled::No;
            }
            if cx.spec.system_databases.contains(&database) {
                return system_missing(cx, &database, &name).unwrap_or(Handled::No);
            }
            match cx.view(&database, &name) {
                View::Missing if !cx.is_ignore_case(&database) && cx.may_write(&database) => {
                    cx.fail("no_such_table", &[("db", &database), ("table", &name)])
                }
                _ => Handled::No,
            }
        }
    }
}

/// The diagnostics area as rows; `None` when a warning of the last statement is counted but
/// not known.
fn conditions(req: &QueryRequest<'_>) -> Option<Vec<(NoteLevel, u16, String)>> {
    let session = req.session;
    if session.notes_unknown {
        return None;
    }
    let mut out: Vec<(NoteLevel, u16, String)> = session
        .notes
        .iter()
        .map(|n| (n.level, n.code, n.message.clone()))
        .collect();
    if let Some((code, message)) = &session.last_error {
        out.push((NoteLevel::Error, *code, message.clone()));
    }
    Some(out)
}

fn count(cx: &Cx<'_>, mut cur: Cursor<'_>) -> Handled {
    let Some(spec) = cx.spec.diagnostics.as_ref() else {
        return Handled::No;
    };
    let inner = cur.group();
    if !inner.is_some_and(|i| i.len() == 1 && i.first().is_some_and(|t| t.value == "*")) {
        return Handled::No;
    }
    let errors_only = if cur.word("warnings") {
        false
    } else if cur.word("errors") {
        true
    } else {
        return Handled::No;
    };
    if !cur.done() {
        return Handled::No;
    }
    let Some(all) = conditions(cx.req) else {
        return Handled::Miss;
    };
    let n = all
        .iter()
        .filter(|c| !errors_only || c.0 == NoteLevel::Error)
        .count();
    let column_spec = if errors_only {
        &spec.error_count
    } else {
        &spec.warning_count
    };
    Handled::one(rows_result(
        "catalog:diagnostics",
        vec![column(cx, column_spec, None)],
        vec![vec![value(&n.to_string())]],
    ))
}

fn diagnostics(cx: &Cx<'_>, mut cur: Cursor<'_>, errors_only: bool) -> Handled {
    let Some(spec) = cx.spec.diagnostics.as_ref() else {
        return Handled::No;
    };
    let number = |cur: &mut Cursor<'_>| {
        let t = cur.advance().filter(|t| t.kind == TokenKind::Number)?;
        t.value.parse::<usize>().ok()
    };
    let (mut offset, mut limit) = (0, usize::MAX);
    if cur.word("limit") {
        let Some(first) = number(&mut cur) else {
            return Handled::No;
        };
        if cur.punct(",") {
            let Some(second) = number(&mut cur) else {
                return Handled::No;
            };
            (offset, limit) = (first, second);
        } else if cur.word("offset") {
            let Some(second) = number(&mut cur) else {
                return Handled::No;
            };
            (offset, limit) = (second, first);
        } else {
            limit = first;
        }
    }
    if !cur.done() {
        return Handled::No;
    }
    let Some(all) = conditions(cx.req) else {
        return Handled::Miss;
    };
    let rows = all
        .into_iter()
        .filter(|c| !errors_only || c.0 == NoteLevel::Error)
        .skip(offset)
        .take(limit)
        .map(|(level, code, message)| {
            vec![
                value(level.name()),
                value(&code.to_string()),
                value(&message),
            ]
        })
        .collect();
    let columns = [&spec.level, &spec.code, &spec.message]
        .into_iter()
        .map(|c| column(cx, c, None))
        .collect();
    Handled::one(rows_result("catalog:diagnostics", columns, rows))
}

/// `OPTIMIZE`, `CHECK`, `ANALYZE`, `REPAIR TABLE`.
pub(crate) fn maintenance(cx: &Cx<'_>) -> Handled {
    let Some(spec) = cx.spec.maintenance.as_ref() else {
        return Handled::No;
    };
    let mut cur = cx.cursor();
    let Some(verb) = cur.advance().map(|t| t.value.clone()) else {
        return Handled::No;
    };
    cur.any(&["local", "no_write_to_binlog"]);
    if !cur.any(&["table", "tables"]) {
        return Handled::No;
    }
    let Some(existing) = spec.tables.get(&verb) else {
        return Handled::No;
    };
    if cx.access().is_none() {
        return Handled::No;
    }
    let mut rows = Vec::new();
    loop {
        let Some((database, name)) = cur.qualified() else {
            return Handled::No;
        };
        let Some(database) = database.or_else(|| cx.req.session.database.clone()) else {
            return cx.no_database();
        };
        let database = cx.canonical(&database);
        if cx.is_ignore_case(&database) {
            return Handled::No;
        }
        if !cx.may_write(&database) {
            return cx.deny_table("SELECT, INSERT", &name);
        }
        let lines = match cx.view(&database, &name) {
            View::NoDatabase => &spec.no_database,
            View::Missing => &spec.missing,
            _ => existing,
        };
        let table = format!("{database}.{name}");
        for [kind, text] in lines {
            let text = text.replace("{db}", &database).replace("{table}", &name);
            rows.push(vec![value(&table), value(&verb), value(kind), value(&text)]);
        }
        if !cur.punct(",") {
            break;
        }
        if rows.len() > 64 {
            return Handled::Miss;
        }
    }
    if !cur.done() {
        return Handled::No;
    }
    let columns = spec.columns.iter().map(|c| column(cx, c, None)).collect();
    let r = rows_result("write:maintenance", columns, rows);
    Handled::one(r)
}

/// The rows of a system listing as this session sees them.
pub(crate) struct ListingRows {
    pub(crate) rows: Vec<Vec<Cell>>,
    /// Columns (by position) whose value is not known for some row added here: a query that
    /// reads one is not handled.
    pub(crate) unknown: BTreeSet<usize>,
}

fn text_of(c: Option<&Cell>) -> String {
    match c {
        Some(Cell::Value(v)) => String::from_utf8_lossy(v).into_owned(),
        _ => String::new(),
    }
}

/// Applies the session's changes to `information_schema.SCHEMATA`, `.TABLES`, `.COLUMNS` and
/// to `mysql.user`. `None`: the listing is one of those, but the change cannot be shown.
pub(crate) fn listing_rows(
    recorded: &Recorded<'_>,
    req: &QueryRequest<'_>,
    table: &TableSpec,
    rows: Vec<Vec<Cell>>,
) -> Option<ListingRows> {
    let mut out = ListingRows {
        rows,
        unknown: BTreeSet::new(),
    };
    let Some(spec) = recorded.catalog else {
        return Some(out);
    };
    let session = req.session;
    let position = |name: &str| {
        table
            .columns
            .iter()
            .position(|c| c.org_name.eq_ignore_ascii_case(name) || c.name.as_str() == name)
    };
    let changed = !session.catalog.tables.is_empty()
        || !session.created_databases.is_empty()
        || !session.dropped_databases.is_empty();
    let sees = |database: &str| {
        spec.accounts
            .get(&session.user)
            .is_some_and(|a| a.global || a.databases.iter().any(|d| d == database))
    };
    let is = |schema: &str, name: &str| {
        table.schema.eq_ignore_ascii_case(schema) && table.name.eq_ignore_ascii_case(name)
    };
    let row_of = |values: &mut dyn FnMut(&str) -> Option<Cell>, unknown: &mut BTreeSet<usize>| {
        table
            .columns
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let name = c.org_name.to_ascii_uppercase();
                values(&name).unwrap_or_else(|| {
                    unknown.insert(i);
                    Cell::Null
                })
            })
            .collect::<Vec<_>>()
    };
    if is("information_schema", "SCHEMATA") && changed {
        let at = position("SCHEMA_NAME")?;
        out.rows
            .retain(|r| !session.dropped_databases.contains(&text_of(r.get(at))));
        for database in session.created_databases.iter().filter(|d| sees(d)) {
            let mut values = |n: &str| match n {
                "CATALOG_NAME" => Some(value("def")),
                "SCHEMA_NAME" => Some(value(database)),
                "SQL_PATH" => Some(Cell::Null),
                _ => None,
            };
            let row = row_of(&mut values, &mut out.unknown);
            out.rows.push(row);
        }
    } else if (is("information_schema", "TABLES") || is("information_schema", "COLUMNS")) && changed
    {
        let schema = position("TABLE_SCHEMA")?;
        let name = position("TABLE_NAME")?;
        let known = spec.show_tables.as_ref()?;
        out.rows.retain(|r| {
            let database = text_of(r.get(schema));
            let table_name = text_of(r.get(name));
            !session.dropped_databases.contains(&database)
                && !session
                    .catalog
                    .table(&database, &table_name)
                    .is_some_and(|t| {
                        t.state == TableState::Dropped
                            || (is("information_schema", "COLUMNS") && !t.created)
                    })
        });
        for t in &session.catalog.tables {
            if !sees(&t.database) {
                continue;
            }
            let data = match &t.state {
                TableState::Data(d) => d,
                TableState::Opaque => return None,
                TableState::Dropped => continue,
            };
            if is("information_schema", "TABLES") {
                if !t.created {
                    continue;
                }
                let mut values = |n: &str| {
                    known
                        .known_columns
                        .get(n)
                        .map(|v| value(&v.replace("{db}", &t.database).replace("{table}", &t.name)))
                };
                let row = row_of(&mut values, &mut out.unknown);
                out.rows.push(row);
            } else {
                for (i, c) in data.columns.iter().enumerate() {
                    let ordinal = i.saturating_add(1).to_string();
                    let mut values = |n: &str| match n {
                        "TABLE_CATALOG" => Some(value("def")),
                        "TABLE_SCHEMA" => Some(value(&t.database)),
                        "TABLE_NAME" => Some(value(&t.name)),
                        "COLUMN_NAME" => Some(value(&c.name)),
                        "ORDINAL_POSITION" => Some(value(&ordinal)),
                        "COLUMN_DEFAULT" => Some(c.default.as_deref().map_or(Cell::Null, value)),
                        "IS_NULLABLE" => Some(value(if c.nullable { "YES" } else { "NO" })),
                        "DATA_TYPE" => Some(value(parse_type(&c.ty).0)),
                        "COLUMN_TYPE" => Some(value(&c.ty)),
                        "COLUMN_KEY" => Some(value(column_key(c, &data.columns))),
                        "EXTRA" => Some(value(extra(c))),
                        _ => None,
                    };
                    let row = row_of(&mut values, &mut out.unknown);
                    out.rows.push(row);
                }
            }
        }
    } else if let Some(grants) = spec.grants.as_ref().filter(|g| g.users_table == table.id)
        && !session.catalog.users.is_empty()
    {
        let user = position("User")?;
        let host = position("Host")?;
        let template = out
            .rows
            .iter()
            .find(|r| text_of(r.get(user)) == grants.row_template && text_of(r.get(host)) == "%")
            .cloned();
        out.rows.retain(|r| {
            let (u, h) = (text_of(r.get(user)), text_of(r.get(host)));
            !session
                .catalog
                .users
                .iter()
                .any(|a| a.dropped && a.user == u && a.host == h)
        });
        for a in session
            .catalog
            .users
            .iter()
            .filter(|a| a.created && !a.dropped)
        {
            let mut row = template.clone()?;
            *row.get_mut(user)? = value(&a.user);
            *row.get_mut(host)? = value(&a.host);
            for (i, c) in table.columns.iter().enumerate() {
                if grants.unknown_columns.contains(&c.org_name) {
                    out.unknown.insert(i);
                }
            }
            // Privileges other than the template's are not spelled out per column.
            if !a.global.is_empty() || !a.scoped.is_empty() {
                for (i, c) in table.columns.iter().enumerate() {
                    if c.org_name.ends_with("_priv") {
                        out.unknown.insert(i);
                    }
                }
            }
            out.rows.push(row);
        }
        out.rows
            .sort_by_key(|r| (text_of(r.get(host)), text_of(r.get(user))));
    }
    Some(out)
}
