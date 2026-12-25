//! `INSERT`, `REPLACE`, `UPDATE`, `DELETE` and `TRUNCATE` against a session's copy of a table:
//! the same checks the reference made (names, types, keys, foreign keys), in the same order,
//! its counts and its texts.

use super::state::{Note, NoteLevel, SessionColumn, SessionTable, TableData, TableState};
use super::value::{self, Conversion, Literal};
use super::{Cursor, Cx, ForeignKey, Handled, View, at_depth0, list, ok, store};
use crate::codec::status;
use crate::responder::{Cell, ColumnSpec, Effect, StatementResult};
use crate::sqltok::{Token, TokenKind};
use crate::tables::{Refused, TableSpec, filter};

/// Rows one statement may insert or change.
const MAX_STATEMENT_ROWS: usize = 256;

/// A statement that ends here.
type Stop = Box<Handled>;

fn stop(h: Handled) -> Stop {
    Box::new(h)
}

/// The statement is outside the grammar.
fn unhandled() -> Stop {
    stop(Handled::No)
}

/// The statement is understood, its outcome is not.
fn miss() -> Stop {
    stop(Handled::Miss)
}

/// The table a statement names.
struct Target {
    database: String,
    name: String,
}

/// Resolves the table of a data statement as the reference did: database, privilege, table.
fn target(
    cx: &Cx<'_>,
    database: Option<String>,
    name: String,
    command: &str,
    missing_database_is_missing_table: bool,
) -> Result<Target, Stop> {
    let Some(database) = database.or_else(|| cx.req.session.database.clone()) else {
        return Err(stop(cx.no_database()));
    };
    if cx.access().is_none() {
        return Err(unhandled());
    }
    let database = cx.canonical(&database);
    if cx.is_ignore_case(&database) {
        return Err(stop(cx.deny_database(&database)));
    }
    if !cx.may_write(&database) {
        return Err(stop(cx.deny_table(command, &name)));
    }
    if !cx.database_exists(&database) {
        return Err(stop(if missing_database_is_missing_table {
            cx.fail("no_such_table", &[("db", &database), ("table", &name)])
        } else {
            cx.fail("unknown_database", &[("db", &database)])
        }));
    }
    let made = matches!(cx.view(&database, &name), View::Session(t) if t.created);
    if cx.spec.system_databases.contains(&database) && !made {
        if !cx.system_table_exists(&database, &name) {
            return Err(stop(
                cx.fail("no_such_table", &[("db", &database), ("table", &name)]),
            ));
        }
        return Err(unhandled());
    }
    if matches!(cx.view(&database, &name), View::Missing | View::NoDatabase) {
        return Err(stop(
            cx.fail("no_such_table", &[("db", &database), ("table", &name)]),
        ));
    }
    Ok(Target { database, name })
}

fn load(cx: &Cx<'_>, t: &Target) -> Result<TableData, Stop> {
    cx.data(&t.database, &t.name).ok_or_else(miss)
}

/// The column layout the condition evaluator needs.
fn layout(cx: &Cx<'_>, t: &Target, data: &TableData) -> Result<TableSpec, Stop> {
    let columns: Option<Vec<ColumnSpec>> = match cx.recorded_spec(&t.database, &t.name) {
        Some(spec) if spec.columns.len() == data.columns.len() => Some(spec.columns.clone()),
        _ => data
            .columns
            .iter()
            .map(|c| value::column_spec(cx.spec, &t.database, &t.name, c))
            .collect(),
    };
    let mut spec = TableSpec::computed(&t.database, &t.name, columns.ok_or_else(miss)?);
    spec.indexed = match cx.recorded_spec(&t.database, &t.name) {
        Some(recorded) => recorded.indexed.clone(),
        None => data
            .columns
            .iter()
            .filter(|c| c.primary || c.unique)
            .map(|c| c.name.clone())
            .collect(),
    };
    Ok(spec)
}

/// One stored value.
type Stored = Option<Vec<u8>>;

fn cells(rows: &[Vec<Stored>]) -> Vec<Vec<Cell>> {
    rows.iter()
        .map(|r| {
            r.iter()
                .map(|v| v.as_ref().map_or(Cell::Null, |s| Cell::Value(s.clone())))
                .collect()
        })
        .collect()
}

/// A stored value as text; bytes that are not UTF-8 give the empty string.
fn text(v: &[u8]) -> &str {
    std::str::from_utf8(v).unwrap_or_default()
}

fn checks_enabled(cx: &Cx<'_>) -> bool {
    !cx.req
        .session
        .variable(&cx.spec.foreign_key_variable)
        .is_some_and(|v| v.eq_ignore_ascii_case("off") || v == "0")
}

fn fk_vars(fk: &ForeignKey) -> [(&'static str, &str); 6] {
    [
        ("db", &fk.database),
        ("table", &fk.table),
        ("name", &fk.name),
        ("column", &fk.column),
        ("referenced", &fk.referenced_table),
        ("referenced_column", &fk.referenced_column),
    ]
}

/// A row of `t` with `values` must find the rows it refers to.
fn check_references(
    cx: &Cx<'_>,
    t: &Target,
    data: &TableData,
    values: &[Stored],
) -> Result<(), Stop> {
    if !checks_enabled(cx) {
        return Ok(());
    }
    for fk in &cx.spec.foreign_keys {
        if fk.database != t.database || fk.table != t.name {
            continue;
        }
        let Some(Some(v)) = data.column(&fk.column).and_then(|i| values.get(i)) else {
            continue;
        };
        let found = match cx.view(&t.database, &fk.referenced_table) {
            View::Missing | View::NoDatabase => false,
            _ => {
                let parent = cx
                    .data(&t.database, &fk.referenced_table)
                    .ok_or_else(miss)?;
                let i = parent.column(&fk.referenced_column).ok_or_else(miss)?;
                parent
                    .rows
                    .iter()
                    .any(|r| r.get(i).and_then(Option::as_ref) == Some(v))
            }
        };
        if !found {
            return Err(stop(cx.fail("fk_child", &fk_vars(fk))));
        }
    }
    Ok(())
}

/// No row may refer to the row `values` of `t`, which goes away or changes its key.
fn check_referenced(
    cx: &Cx<'_>,
    t: &Target,
    data: &TableData,
    values: &[Stored],
) -> Result<(), Stop> {
    if !checks_enabled(cx) {
        return Ok(());
    }
    for fk in &cx.spec.foreign_keys {
        if fk.database != t.database || fk.referenced_table != t.name {
            continue;
        }
        let Some(Some(v)) = data
            .column(&fk.referenced_column)
            .and_then(|i| values.get(i))
        else {
            continue;
        };
        if matches!(
            cx.view(&t.database, &fk.table),
            View::Missing | View::NoDatabase
        ) {
            continue;
        }
        let child = cx.data(&t.database, &fk.table).ok_or_else(miss)?;
        let i = child.column(&fk.column).ok_or_else(miss)?;
        if child
            .rows
            .iter()
            .any(|r| r.get(i).and_then(Option::as_ref) == Some(v))
        {
            return Err(stop(cx.fail("fk_parent", &fk_vars(fk))));
        }
    }
    Ok(())
}

/// The keys of a table: name and columns.
fn keys(t: &Target, data: &TableData) -> Vec<(String, Vec<usize>)> {
    let mut out = Vec::new();
    let primary: Vec<usize> = data
        .columns
        .iter()
        .enumerate()
        .filter(|(_, c)| c.primary)
        .map(|(i, _)| i)
        .collect();
    if !primary.is_empty() {
        out.push((format!("{}.PRIMARY", t.name), primary));
    }
    for (i, c) in data.columns.iter().enumerate() {
        if c.unique {
            out.push((format!("{}.{}", t.name, c.name), vec![i]));
        }
    }
    out
}

/// Whether two values of a text column are one under the accent- and case-insensitive
/// collation: `None` when that is not known.
fn same_text(a: &[u8], b: &[u8]) -> Option<bool> {
    if a.eq_ignore_ascii_case(b) {
        return Some(true);
    }
    if a.is_ascii() && b.is_ascii() {
        return Some(false);
    }
    // An accented letter compares equal to letters without the accent, so only values whose
    // ASCII letters fit into one another may be one.
    let skeleton = |s: &[u8]| {
        s.iter()
            .filter(|b| b.is_ascii())
            .map(u8::to_ascii_lowercase)
            .collect::<Vec<u8>>()
    };
    let (x, y) = (skeleton(a), skeleton(b));
    let within = |s: &[u8], l: &[u8]| {
        let mut rest = l.iter();
        s.iter().all(|c| rest.any(|d| d == c))
    };
    if within(&x, &y) || within(&y, &x) {
        None
    } else {
        Some(false)
    }
}

fn holds_bytes(ty: &str) -> bool {
    ty.contains("binary") || ty.contains("blob")
}

/// The row of `data` (other than `skip`) holding the same key as `row`, with the key's name
/// and value.
fn duplicate(
    keys: &[(String, Vec<usize>)],
    data: &TableData,
    row: &[Stored],
    skip: Option<usize>,
) -> Result<Option<(usize, String, String)>, Stop> {
    for (name, columns) in keys {
        let key: Option<Vec<&Vec<u8>>> = columns
            .iter()
            .map(|&i| row.get(i).and_then(Option::as_ref))
            .collect();
        let Some(key) = key else { continue };
        for (n, other) in data.rows.iter().enumerate() {
            if Some(n) == skip {
                continue;
            }
            let mut same = true;
            for (&i, v) in columns.iter().zip(&key) {
                let Some(o) = other.get(i).and_then(Option::as_ref) else {
                    same = false;
                    break;
                };
                let exact = data.columns.get(i).is_some_and(|c| holds_bytes(&c.ty));
                let equal = if exact {
                    o == *v
                } else {
                    same_text(o, v).ok_or_else(miss)?
                };
                if !equal {
                    same = false;
                    break;
                }
            }
            if same {
                let value = key
                    .iter()
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<Vec<_>>()
                    .join("-");
                return Ok(Some((n, name.clone(), value)));
            }
        }
    }
    Ok(None)
}

/// Puts the rows in the order of the primary key, which is the order the storage engine reads
/// them in. A text key with other than ASCII letters is left as it is.
fn order_by_key(data: &mut TableData) {
    let primary: Vec<(usize, bool)> = data
        .columns
        .iter()
        .enumerate()
        .filter(|(_, c)| c.primary)
        .map(|(i, c)| {
            let (base, ..) = value::parse_type(&c.ty);
            let number = matches!(
                base,
                "tinyint"
                    | "smallint"
                    | "mediumint"
                    | "int"
                    | "bigint"
                    | "decimal"
                    | "float"
                    | "double"
            );
            (i, number)
        })
        .collect();
    let comparable = data.rows.iter().all(|r| {
        primary.iter().all(|&(i, number)| {
            r.get(i)
                .and_then(Option::as_ref)
                .is_some_and(|v| number || v.is_ascii())
        })
    });
    if primary.is_empty() || !comparable {
        return;
    }
    data.rows.sort_by(|a, b| {
        for &(i, number) in &primary {
            let at = |r: &Vec<Stored>| r.get(i).cloned().flatten().unwrap_or_default();
            let (x, y) = (at(a), at(b));
            let order = if number {
                let n = |v: &[u8]| text(v).parse::<i128>().ok();
                match (n(&x), n(&y)) {
                    (Some(p), Some(q)) => p.cmp(&q),
                    _ => text(&x)
                        .parse::<f64>()
                        .unwrap_or(0.0)
                        .total_cmp(&text(&y).parse::<f64>().unwrap_or(0.0)),
                }
            } else {
                x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase())
            };
            if !order.is_eq() {
                return order;
            }
        }
        std::cmp::Ordering::Equal
    });
}

/// Saves the table and answers.
fn commit(
    cx: &Cx<'_>,
    t: &Target,
    data: TableData,
    created: bool,
    mut answer: StatementResult,
) -> Result<Handled, Stop> {
    let mut catalog = cx.req.session.catalog.clone();
    catalog.put_table(SessionTable {
        database: t.database.clone(),
        name: t.name.clone(),
        created,
        state: TableState::Data(data),
    });
    answer.effects.push(store(catalog).ok_or_else(miss)?);
    Ok(Handled::one(answer))
}

fn is_created(cx: &Cx<'_>, t: &Target) -> bool {
    matches!(cx.view(&t.database, &t.name), View::Session(s) if s.created)
}

/// Column names listed by `(a, b, …)`.
fn column_list(cx: &Cx<'_>, data: &TableData, inner: &[Token]) -> Result<Vec<usize>, Stop> {
    let mut out = Vec::new();
    let mut written: Vec<String> = Vec::new();
    for item in list(inner) {
        let mut cur = cx.cursor().over(item);
        let name = cur.ident().ok_or_else(unhandled)?;
        if !cur.done() {
            return Err(unhandled());
        }
        let Some(i) = data.column(&name) else {
            return Err(stop(cx.fail(
                "unknown_column",
                &[("column", &name), ("clause", "field list")],
            )));
        };
        if let Some(first) = out.iter().zip(&written).find(|(o, _)| **o == i) {
            // The server names it as it was written the first time.
            return Err(stop(
                cx.fail("field_specified_twice", &[("column", first.1)]),
            ));
        }
        out.push(i);
        written.push(name);
    }
    Ok(out)
}

/// One row to insert: the value written for each column (`None`: not mentioned).
type Written = Vec<Option<Literal>>;

struct Insert {
    rows: Vec<Written>,
    /// The values came from a `SELECT`.
    selected: bool,
    /// The index bits of that `SELECT`'s status.
    status: u16,
    ignore: bool,
    replace: bool,
    on_duplicate: Vec<(usize, Expr)>,
}

pub(crate) fn insert(cx: &Cx<'_>) -> Handled {
    run_insert(cx).unwrap_or_else(|h| *h)
}

fn run_insert(cx: &Cx<'_>) -> Result<Handled, Stop> {
    let mut cur = cx.cursor();
    let replace = cur.word("replace");
    if !replace && !cur.word("insert") {
        return Err(unhandled());
    }
    cur.any(&["low_priority", "delayed", "high_priority"]);
    let ignore = cur.word("ignore");
    cur.word("into");
    let (database, name) = cur.qualified().ok_or_else(unhandled)?;
    let command = if replace { "REPLACE" } else { "INSERT" };
    let t = target(cx, database, name, command, false)?;
    let data = load(cx, &t)?;
    let statement = parse_insert(cx, cur, &data, replace, ignore)?;
    apply_insert(cx, &t, data, statement)
}

fn parse_insert<'a>(
    cx: &Cx<'a>,
    mut cur: Cursor<'a>,
    data: &TableData,
    replace: bool,
    ignore: bool,
) -> Result<Insert, Stop> {
    let mut columns: Vec<usize> = (0..data.columns.len()).collect();
    let mut explicit = false;
    if cur.peek().is_some_and(|t| t.is_punct("("))
        && !cur.peek_at(1).is_some_and(|t| t.is_word("select"))
    {
        let inner = cur.group().ok_or_else(unhandled)?;
        columns = column_list(cx, data, inner)?;
        explicit = true;
    }
    let width = data.columns.len();
    let mut rows: Vec<Written> = Vec::new();
    let mut selected = false;
    let mut read_status = 0;
    let tail_at = |cur: &Cursor<'a>| {
        let rest = cur.rest();
        at_depth0(rest, |t| t.is_word("on"))
            .filter(|&i| rest.get(i + 1).is_some_and(|t| t.is_word("duplicate")))
    };
    if cur.any(&["values", "value"]) {
        loop {
            cur.word("row");
            let inner = cur.group().ok_or_else(unhandled)?;
            let items = if inner.is_empty() {
                Vec::new()
            } else {
                list(inner)
            };
            let number = rows.len().saturating_add(1).to_string();
            let expected = if items.is_empty() && !explicit {
                0
            } else {
                columns.len()
            };
            if items.len() != expected {
                return Err(stop(cx.fail("column_count", &[("row", &number)])));
            }
            let mut row: Written = vec![None; width];
            for (item, &i) in items.iter().zip(&columns) {
                let v = written_value(cx, &cur, item)?;
                if let Some(slot) = row.get_mut(i) {
                    *slot = Some(v);
                }
            }
            rows.push(row);
            if rows.len() > MAX_STATEMENT_ROWS {
                return Err(miss());
            }
            if !cur.punct(",") {
                break;
            }
        }
    } else if cur.word("set") {
        if explicit {
            return Err(unhandled());
        }
        let end = tail_at(&cur).unwrap_or(cur.rest().len());
        let assignments = cur.rest().get(..end).ok_or_else(unhandled)?;
        cur.at = cur.at.saturating_add(end);
        let mut row: Written = vec![None; width];
        for item in list(assignments) {
            let mut c = cur.over(item);
            let (i, negate) = assignment_start(cx, &mut c, data)?;
            let mut v = written_value(cx, &cur, c.rest())?;
            if negate {
                v = v.negated().ok_or_else(unhandled)?;
            }
            if let Some(slot) = row.get_mut(i) {
                *slot = Some(v);
            }
        }
        rows.push(row);
    } else if cur.peek().is_some_and(|t| t.is_word("select")) {
        let end = tail_at(&cur).unwrap_or(cur.rest().len());
        let select = cur.rest().get(..end).ok_or_else(unhandled)?;
        cur.at = cur.at.saturating_add(end);
        let result = cx.recorded.select(cx.req, select).ok_or_else(miss)?;
        if result.error.is_some() {
            return Err(stop(Handled::one(result)));
        }
        let got = result.columns.as_ref().map_or(0, Vec::len);
        if got != columns.len() {
            return Err(stop(cx.fail("column_count", &[("row", "1")])));
        }
        selected = true;
        read_status = result.status_add & status::NO_INDEX_USED;
        for r in &result.rows {
            let mut row: Written = vec![None; width];
            for (cell, &i) in r.iter().zip(&columns) {
                if let Some(slot) = row.get_mut(i) {
                    *slot = Some(match cell {
                        Cell::Null => Literal::Null,
                        Cell::Value(v) => stored_literal(v),
                    });
                }
            }
            rows.push(row);
            if rows.len() > MAX_STATEMENT_ROWS {
                return Err(miss());
            }
        }
    } else {
        return Err(unhandled());
    }
    let mut on_duplicate = Vec::new();
    if cur.words(&["on", "duplicate", "key", "update"]) {
        for item in list(cur.rest()) {
            let mut c = cur.over(item);
            let (i, negate) = assignment_start(cx, &mut c, data)?;
            let e = expression(cx, &mut c, data, negate, true, 0)?;
            if !c.done() {
                return Err(unhandled());
            }
            on_duplicate.push((i, e));
        }
        cur.at = cur.toks.len();
    }
    if !cur.done() {
        return Err(unhandled());
    }
    Ok(Insert {
        rows,
        selected,
        status: read_status,
        ignore,
        replace,
        on_duplicate,
    })
}

/// A value written in `VALUES` or `SET`: a literal, or a constant expression.
fn written_value(cx: &Cx<'_>, cur: &Cursor<'_>, item: &[Token]) -> Result<Literal, Stop> {
    let mut c = cur.over(item);
    if item.first().is_some_and(|t| t.is_word("default")) {
        let v = value::literal(&mut c).ok_or_else(unhandled)?;
        return if c.done() { Ok(v) } else { Err(unhandled()) };
    }
    let env = cx.env();
    let v = super::expr::evaluate(&env, item).ok_or_else(miss)?;
    // A client can name a large variable as often as a statement holds.
    if !crate::work::spend(literal_len(&v)) {
        return Err(miss());
    }
    Ok(v)
}

fn literal_len(v: &Literal) -> usize {
    match v {
        Literal::Text(t) | Literal::Number(t) => t.len(),
        Literal::Binary(b) => b.len(),
        Literal::Null | Literal::Default | Literal::Now => 0,
    }
}

/// A stored value read back: text, or bytes.
fn stored_literal(v: &[u8]) -> Literal {
    match std::str::from_utf8(v) {
        Ok(t) => Literal::Text(t.to_owned()),
        Err(_) => Literal::Binary(v.to_vec()),
    }
}

/// `column =`, and whether a minus sign stands before the value.
fn assignment_start(
    cx: &Cx<'_>,
    cur: &mut Cursor<'_>,
    data: &TableData,
) -> Result<(usize, bool), Stop> {
    let (qualifier, name) = cur.qualified().ok_or_else(unhandled)?;
    let _ = qualifier;
    let op = cur.advance().ok_or_else(unhandled)?;
    if !matches!(op.value.as_str(), "=" | ":=") {
        return Err(unhandled());
    }
    let negate = cur.punct("-");
    let Some(i) = data.column(&name) else {
        return Err(stop(cx.fail(
            "unknown_column",
            &[("column", &name), ("clause", "field list")],
        )));
    };
    Ok((i, negate))
}

/// The row as it goes into the table, the id it generated and the notes it raised.
struct Built {
    values: Vec<Stored>,
    generated: Option<u64>,
    explicit: Option<u64>,
    notes: Vec<Note>,
}

fn build(
    cx: &Cx<'_>,
    data: &TableData,
    written: &Written,
    number: u64,
    next_auto: u64,
    ignore: bool,
) -> Result<Built, Stop> {
    let row = number.to_string();
    let mut out = Built {
        values: Vec::with_capacity(data.columns.len()),
        generated: None,
        explicit: None,
        notes: Vec::new(),
    };
    for (column, v) in data.columns.iter().zip(written) {
        let v = match v {
            None | Some(Literal::Default) => {
                if column.auto_increment {
                    None
                } else if let Some(d) = &column.default {
                    Some(value::default_value(cx, d).ok_or_else(miss)?)
                } else if column.nullable {
                    out.values.push(None);
                    continue;
                } else if ignore {
                    out.notes.extend(cx.note(
                        NoteLevel::Warning,
                        "no_default",
                        &[("column", &column.name)],
                    ));
                    let v = super::ddl::implicit_value(column).ok_or_else(miss)?;
                    out.values.push(Some(v.into_bytes()));
                    continue;
                } else {
                    return Err(stop(cx.fail("no_default", &[("column", &column.name)])));
                }
            }
            Some(Literal::Null) if column.auto_increment => None,
            Some(Literal::Null) if column.nullable => {
                out.values.push(None);
                continue;
            }
            Some(Literal::Null) if ignore => {
                out.notes.extend(cx.note(
                    NoteLevel::Warning,
                    "bad_null",
                    &[("column", &column.name)],
                ));
                let v = super::ddl::implicit_value(column).ok_or_else(miss)?;
                out.values.push(Some(v.into_bytes()));
                continue;
            }
            Some(Literal::Null) => {
                return Err(stop(cx.fail("bad_null", &[("column", &column.name)])));
            }
            Some(v) => Some(v.clone()),
        };
        let mut stored: Stored = None;
        if let Some(v) = v {
            let converted = convert(cx, column, &v, &row, &mut out.notes);
            // What `IGNORE` stores for a value it refuses is not worked out.
            stored = Some(converted.map_err(|h| if ignore { miss() } else { h })?);
        }
        if column.auto_increment {
            let id = stored.as_deref().and_then(|s| text(s).parse::<u64>().ok());
            match id {
                Some(id) if id != 0 => out.explicit = Some(id),
                _ if stored.as_deref().is_none_or(|s| s == b"0") => {
                    out.generated = Some(next_auto);
                    stored = Some(next_auto.to_string().into_bytes());
                }
                _ => {}
            }
        }
        out.values.push(stored);
    }
    if out.values.len() != data.columns.len() {
        return Err(miss());
    }
    Ok(out)
}

fn convert(
    cx: &Cx<'_>,
    column: &SessionColumn,
    v: &Literal,
    row: &str,
    notes: &mut Vec<Note>,
) -> Result<Vec<u8>, Stop> {
    match value::convert(cx, column, v) {
        Conversion::Value(v) => Ok(v),
        Conversion::Truncated(v) => {
            notes.extend(cx.note(
                NoteLevel::Note,
                "truncated",
                &[("column", &column.name), ("row", row)],
            ));
            Ok(v)
        }
        Conversion::Noted(v, key, kind, written) => {
            notes.extend(cx.note(
                NoteLevel::Note,
                key,
                &[
                    ("column", &column.name),
                    ("row", row),
                    ("type", kind),
                    ("value", &written),
                ],
            ));
            Ok(v)
        }
        Conversion::Refused(key, kind, written) => Err(stop(cx.fail(
            key,
            &[
                ("column", &column.name),
                ("row", row),
                ("type", kind),
                ("value", &written),
            ],
        ))),
        Conversion::Unknown => Err(miss()),
    }
}

fn info(cx: &Cx<'_>, template: &crate::template::Template, vars: &[(&str, u64)]) -> String {
    template.render(&|n, _| {
        let _ = cx;
        vars.iter()
            .find(|(k, _)| *k == n)
            .map(|(_, v)| v.to_string())
    })
}

/// Whether the server gives this row an id.
fn generates(data: &TableData, written: &Written) -> bool {
    data.columns.iter().zip(written).any(|(column, v)| {
        column.auto_increment
            && match v {
                None | Some(Literal::Default | Literal::Null) => true,
                Some(Literal::Number(n) | Literal::Text(n)) => n == "0",
                Some(Literal::Now | Literal::Binary(_)) => false,
            }
    })
}

/// A row was refused. InnoDB has by then set aside an id for every row of the statement that
/// wanted one, and does not give them back.
fn refused(cx: &Cx<'_>, t: &Target, created: bool, wanted: u64, mut failure: Stop) -> Stop {
    if wanted > 0
        && let Some(mut data) = cx.data(&t.database, &t.name)
        && let Handled::Results(results) = failure.as_mut()
        && let Some(result) = results.first_mut()
    {
        data.next_auto = data.next_auto.saturating_add(wanted);
        let mut catalog = cx.req.session.catalog.clone();
        catalog.put_table(SessionTable {
            database: t.database.clone(),
            name: t.name.clone(),
            created,
            state: TableState::Data(data),
        });
        result.effects.extend(store(catalog));
    }
    failure
}

fn apply_insert(
    cx: &Cx<'_>,
    t: &Target,
    mut data: TableData,
    statement: Insert,
) -> Result<Handled, Stop> {
    let created = is_created(cx, t);
    let keys = keys(t, &data);
    let records = u64::try_from(statement.rows.len()).unwrap_or(u64::MAX);
    let (mut affected, mut duplicates) = (0u64, 0u64);
    let (mut first_generated, mut last_explicit) = (None, None);
    let mut updated_id = None;
    let mut notes = Vec::new();
    // `VALUES()` is warned of when the statement is read, whether a row is a duplicate or not.
    let deprecated = statement.on_duplicate.iter().any(|(_, e)| e.uses_values());
    let first_id = data.next_auto;
    let wanted = statement
        .rows
        .iter()
        .filter(|w| generates(&data, w))
        .count();
    let wanted = u64::try_from(wanted).unwrap_or(u64::MAX);
    for (n, written) in statement.rows.iter().enumerate() {
        let number = u64::try_from(n).unwrap_or(u64::MAX).saturating_add(1);
        let built = build(cx, &data, written, number, data.next_auto, statement.ignore)?;
        notes.extend(built.notes.iter().cloned());
        // The id moves past a row only once the row is kept: a skipped one is used again.
        let after = built
            .generated
            .or(built.explicit)
            .map_or(0, |id| id.saturating_add(1));
        if let Some((other, key, value)) = duplicate(&keys, &data, &built.values, None)? {
            if statement.replace {
                let old = data.rows.get(other).cloned().ok_or_else(miss)?;
                check_referenced(cx, t, &data, &old)
                    .and_then(|()| check_references(cx, t, &data, &built.values))
                    .map_err(|h| refused(cx, t, created, wanted, h))?;
                if let Some(slot) = data.rows.get_mut(other) {
                    *slot = built.values;
                }
                data.next_auto = data.next_auto.max(after);
                affected = affected.saturating_add(2);
                last_explicit = built.explicit.or(last_explicit);
                continue;
            }
            if !statement.on_duplicate.is_empty() {
                let old = data.rows.get(other).cloned().ok_or_else(miss)?;
                let mut new = old.clone();
                for (i, e) in &statement.on_duplicate {
                    let v = evaluate(cx, &data, e, &new, Some(&built.values))?;
                    let column = data.columns.get(*i).ok_or_else(miss)?;
                    let v = match v {
                        Literal::Null if !column.nullable => {
                            return Err(stop(cx.fail("bad_null", &[("column", &column.name)])));
                        }
                        Literal::Null => None,
                        v => Some(convert(cx, column, &v, &number.to_string(), &mut notes)?),
                    };
                    if let Some(slot) = new.get_mut(*i) {
                        *slot = v;
                    }
                }
                if new != old {
                    check_references(cx, t, &data, &new)
                        .map_err(|h| refused(cx, t, created, wanted, h))?;
                    updated_id = data
                        .columns
                        .iter()
                        .position(|c| c.auto_increment)
                        .and_then(|i| text(new.get(i)?.as_ref()?).parse().ok());
                    if let Some(slot) = data.rows.get_mut(other) {
                        *slot = new;
                    }
                    affected = affected.saturating_add(2);
                    duplicates = duplicates.saturating_add(1);
                }
                continue;
            }
            if statement.ignore {
                notes.extend(cx.note(
                    NoteLevel::Warning,
                    "duplicate_key",
                    &[("key", &key), ("value", &value)],
                ));
                duplicates = duplicates.saturating_add(1);
                continue;
            }
            let failure = stop(cx.fail("duplicate_key", &[("key", &key), ("value", &value)]));
            return Err(refused(cx, t, created, wanted, failure));
        }
        if let Err(h) = check_references(cx, t, &data, &built.values) {
            // `INSERT IGNORE` turns the foreign-key error into a warning and skips the row.
            if statement.ignore {
                if let Handled::Results(r) = *h
                    && let Some(crate::responder::ErrorOut::Fields { code, message, .. }) =
                        r.into_iter().next().and_then(|r| r.error)
                {
                    notes.push(Note {
                        level: NoteLevel::Warning,
                        code,
                        message,
                    });
                    continue;
                }
                return Err(miss());
            }
            return Err(refused(cx, t, created, wanted, h));
        }
        data.next_auto = data.next_auto.max(after);
        data.rows.push(built.values);
        affected = affected.saturating_add(1);
        first_generated = first_generated.or(built.generated);
        last_explicit = built.explicit.or(last_explicit);
    }
    if wanted > 0 {
        data.next_auto = data.next_auto.max(first_id.saturating_add(wanted));
    }
    if deprecated {
        notes.extend(cx.note(NoteLevel::Warning, "values_deprecated", &[]));
    }
    let warnings = u64::try_from(notes.len()).unwrap_or(u64::MAX);
    let mut answer = ok("write:insert", affected, notes);
    answer.status_add = statement.status;
    answer.ok.last_insert_id = first_generated
        .or(updated_id)
        .or(if affected > 0 { last_explicit } else { None })
        .unwrap_or(0);
    if statement.selected || records > 1 {
        answer.ok.info = info(
            cx,
            &cx.spec.info.records,
            &[
                ("records", records),
                ("duplicates", duplicates),
                ("warnings", warnings),
            ],
        );
    }
    if let Some(id) = first_generated {
        answer.effects.push(Effect::LastInsertId(id));
    }
    order_by_key(&mut data);
    commit(cx, t, data, created, answer)
}

/// The right-hand side of an assignment.
enum Expr {
    Literal(Literal),
    Column(usize),
    /// Column, operator, number.
    Arithmetic(usize, char, String),
    /// A function the evaluator computes, over columns and literals.
    Call(String, Vec<Expr>),
    /// `VALUES(column)` of `ON DUPLICATE KEY UPDATE`.
    Values(usize),
}

impl Expr {
    fn uses_values(&self) -> bool {
        match self {
            Expr::Values(_) => true,
            Expr::Call(_, a) => a.iter().any(Expr::uses_values),
            _ => false,
        }
    }
}

fn expression(
    cx: &Cx<'_>,
    cur: &mut Cursor<'_>,
    data: &TableData,
    negate: bool,
    upsert: bool,
    depth: usize,
) -> Result<Expr, Stop> {
    if depth > 4 {
        return Err(unhandled());
    }
    let call = cur.peek_at(1).is_some_and(|t| t.is_punct("("));
    let function = cur
        .peek()
        .filter(|t| t.kind == TokenKind::Word && call && !negate)
        .filter(|t| super::expr::FUNCTIONS.contains(&t.value.as_str()));
    if let Some(function) = function {
        let name = function.value.clone();
        cur.advance();
        let inner = cur.group().ok_or_else(unhandled)?;
        let mut args = Vec::new();
        for item in list(inner) {
            let mut c = cur.over(item);
            args.push(expression(cx, &mut c, data, false, upsert, depth + 1)?);
            if !c.done() {
                return Err(unhandled());
            }
        }
        return Ok(Expr::Call(name, args));
    }
    if !negate && call && upsert && cur.word("values") {
        let inner = cur.group().ok_or_else(unhandled)?;
        let mut c = cur.over(inner);
        let name = c.ident().ok_or_else(unhandled)?;
        let i = data.column(&name).ok_or_else(unhandled)?;
        return Ok(Expr::Values(i));
    }
    let is_name = cur.peek().is_some_and(|t| {
        t.kind == TokenKind::QuotedIdent
            || (t.kind == TokenKind::Word
                && ![
                    "null",
                    "true",
                    "false",
                    "default",
                    "now",
                    "current_timestamp",
                    "current_date",
                ]
                .contains(&t.value.as_str()))
    });
    if !negate && is_name && !call {
        let (_, name) = cur.qualified().ok_or_else(unhandled)?;
        let Some(i) = data.column(&name) else {
            return Err(stop(cx.fail(
                "unknown_column",
                &[("column", &name), ("clause", "field list")],
            )));
        };
        let op = cur.peek().and_then(|t| match t.value.as_str() {
            "+" => Some('+'),
            "-" => Some('-'),
            "*" => Some('*'),
            _ => None,
        });
        if let Some(op) = op {
            cur.advance();
            let n = cur.advance().filter(|t| t.kind == TokenKind::Number);
            let n = n.ok_or_else(unhandled)?;
            return Ok(Expr::Arithmetic(i, op, n.value.clone()));
        }
        return Ok(Expr::Column(i));
    }
    // The rest of the expression is a constant.
    let rest = cur.rest();
    cur.at = cur.toks.len();
    let env = cx.env();
    let mut v = super::expr::evaluate(&env, rest).ok_or_else(miss)?;
    if negate {
        v = v.negated().ok_or_else(unhandled)?;
    }
    Ok(Expr::Literal(v))
}

/// The value of an expression for one row.
fn evaluate(
    cx: &Cx<'_>,
    data: &TableData,
    e: &Expr,
    row: &[Stored],
    inserted: Option<&[Stored]>,
) -> Result<Literal, Stop> {
    let column = |from: &[Stored], i: usize| match from.get(i).and_then(Option::as_ref) {
        Some(v) => stored_literal(v),
        None => Literal::Null,
    };
    let out = match e {
        Expr::Literal(Literal::Default) => return Err(unhandled()),
        Expr::Literal(v) => v.clone(),
        Expr::Column(i) => column(row, *i),
        Expr::Values(i) => column(inserted.ok_or_else(miss)?, *i),
        Expr::Arithmetic(i, op, n) => match row.get(*i).and_then(Option::as_ref) {
            None => Literal::Null,
            Some(v) => {
                let v = text(v);
                let decimals = |s: &str| s.split_once('.').map_or(0, |(_, f)| f.len());
                let (a, b): (f64, f64) = match (v.parse(), n.parse()) {
                    (Ok(a), Ok(b)) => (a, b),
                    _ => return Err(miss()),
                };
                let (r, places) = match op {
                    '+' => (a + b, decimals(v).max(decimals(n))),
                    '-' => (a - b, decimals(v).max(decimals(n))),
                    _ => (a * b, decimals(v).saturating_add(decimals(n))),
                };
                if !r.is_finite() || r.abs() > 1e15 || data.columns.get(*i).is_none() {
                    return Err(miss());
                }
                Literal::Number(format!("{r:.*}", places.min(10)))
            }
        },
        Expr::Call(name, args) => {
            let mut values = Vec::with_capacity(args.len());
            for a in args {
                values.push(evaluate(cx, data, a, row, inserted)?);
            }
            super::expr::apply(&cx.env(), name, &values).ok_or_else(miss)?
        }
    };
    // Evaluated once for every row it changes, so what it makes is counted for each.
    if !crate::work::spend(literal_len(&out)) {
        return Err(miss());
    }
    Ok(out)
}

/// `WHERE`, `ORDER BY` and `LIMIT` of an `UPDATE` or `DELETE`, and the rows they pick.
struct Selection {
    rows: Vec<usize>,
    /// The server reports `no_index_used` for a statement it did not read by index.
    status: u16,
    notes: Vec<Note>,
}

fn selection(
    cx: &Cx<'_>,
    t: &Target,
    data: &TableData,
    mut tail: &[Token],
) -> Result<Selection, Stop> {
    let spec = layout(cx, t, data)?;
    let mut condition: &[Token] = &[];
    if tail.first().is_some_and(|x| x.is_word("where")) {
        let after = tail.get(1..).unwrap_or_default();
        let end =
            at_depth0(after, |x| x.is_word("order") || x.is_word("limit")).unwrap_or(after.len());
        condition = after.get(..end).unwrap_or_default();
        if condition.is_empty() {
            return Err(unhandled());
        }
        tail = after.get(end..).unwrap_or_default();
    }
    let mut order = None;
    if let [o, by, after @ ..] = tail
        && o.is_word("order")
        && by.is_word("by")
    {
        let end = at_depth0(after, |x| x.is_word("limit")).unwrap_or(after.len());
        let mut c = cx.cursor().over(after.get(..end).unwrap_or_default());
        let (_, name) = c.qualified().ok_or_else(unhandled)?;
        let descending = c.word("desc");
        if !descending {
            c.word("asc");
        }
        if !c.done() {
            return Err(unhandled());
        }
        let Some(i) = data.column(&name) else {
            return Err(stop(cx.fail(
                "unknown_column",
                &[("column", &name), ("clause", "order clause")],
            )));
        };
        order = Some((i, descending));
        tail = after.get(end..).unwrap_or_default();
    }
    let mut limit = usize::MAX;
    if let [l, n] = tail
        && l.is_word("limit")
        && n.kind == TokenKind::Number
    {
        limit = n.value.parse().map_err(|_| unhandled())?;
        tail = &[];
    }
    if !tail.is_empty() {
        return Err(unhandled());
    }
    let rows = cells(&data.rows);
    let filtered = match filter(
        cx.req,
        cx.recorded.variables,
        &spec,
        &t.database,
        &t.name,
        condition,
        &rows,
    ) {
        Ok(f) => f,
        Err(Refused::Unhandled) => return Err(miss()),
        Err(Refused::Column(c)) => {
            return Err(stop(cx.fail(
                "unknown_column",
                &[("column", &c), ("clause", "where clause")],
            )));
        }
    };
    let mut picked = filtered.keep;
    if let Some((i, descending)) = order {
        picked.sort_by(|&a, &b| {
            let at = |n: usize| data.rows.get(n).and_then(|r| r.get(i)).cloned().flatten();
            let (x, y) = (at(a), at(b));
            let number = |v: &Option<Vec<u8>>| v.as_deref().map(|v| text(v).parse::<f64>());
            let o = match (number(&x), number(&y)) {
                (Some(Ok(p)), Some(Ok(q))) => {
                    p.partial_cmp(&q).unwrap_or(std::cmp::Ordering::Equal)
                }
                _ => x
                    .map(|s| s.to_ascii_lowercase())
                    .cmp(&y.map(|s| s.to_ascii_lowercase())),
            };
            if descending { o.reverse() } else { o }
        });
    }
    picked.truncate(limit);
    // In strict mode a write refuses what a read only warns of.
    let strict = cx.req.session.variable("sql_mode").is_none_or(|mode| {
        let mode = mode.to_ascii_uppercase();
        mode.contains("STRICT") || mode.contains("TRADITIONAL")
    });
    if strict
        && let Some((key, value, column)) =
            filtered.warnings.iter().find(|w| w.0 == "truncated_double")
    {
        return Err(stop(cx.fail(key, &[("value", value), ("column", column)])));
    }
    let notes = filtered
        .warnings
        .iter()
        .filter_map(|(key, value, column)| {
            cx.note(
                NoteLevel::Warning,
                key,
                &[
                    ("value", value),
                    ("column", column),
                    ("type", "datetime"),
                    ("row", "1"),
                ],
            )
        })
        .collect();
    let status = if filtered.indexed {
        0
    } else {
        status::NO_INDEX_USED
    };
    Ok(Selection {
        rows: picked,
        notes,
        status,
    })
}

pub(crate) fn update(cx: &Cx<'_>) -> Handled {
    run_update(cx).unwrap_or_else(|h| *h)
}

fn run_update(cx: &Cx<'_>) -> Result<Handled, Stop> {
    let mut cur = cx.cursor();
    if !cur.word("update") {
        return Err(unhandled());
    }
    cur.word("low_priority");
    let ignore = cur.word("ignore");
    let (database, name) = cur.qualified().ok_or_else(unhandled)?;
    if !cur.word("set") || ignore {
        return Err(unhandled());
    }
    let t = target(cx, database, name, "UPDATE", false)?;
    let mut data = load(cx, &t)?;
    let created = is_created(cx, &t);
    let rest = cur.rest();
    let end = at_depth0(rest, |x| {
        x.is_word("where") || x.is_word("order") || x.is_word("limit")
    })
    .unwrap_or(rest.len());
    let mut assignments = Vec::new();
    for item in list(rest.get(..end).unwrap_or_default()) {
        let mut c = cur.over(item);
        let (i, negate) = assignment_start(cx, &mut c, &data)?;
        let e = expression(cx, &mut c, &data, negate, false, 0)?;
        if !c.done() {
            return Err(unhandled());
        }
        assignments.push((i, e));
    }
    let selected = selection(cx, &t, &data, rest.get(end..).unwrap_or_default())?;
    let keys = keys(&t, &data);
    let matched = u64::try_from(selected.rows.len()).unwrap_or(u64::MAX);
    let mut changed = 0u64;
    let mut notes = selected.notes;
    for (n, &at) in selected.rows.iter().enumerate() {
        let number = u64::try_from(n).unwrap_or(u64::MAX).saturating_add(1);
        let old = data.rows.get(at).cloned().ok_or_else(miss)?;
        let mut new = old.clone();
        for (i, e) in &assignments {
            let v = evaluate(cx, &data, e, &new, None)?;
            let column = data.columns.get(*i).ok_or_else(miss)?;
            let v = match v {
                Literal::Null if !column.nullable => {
                    return Err(stop(cx.fail("bad_null", &[("column", &column.name)])));
                }
                Literal::Null => None,
                v => Some(convert(cx, column, &v, &number.to_string(), &mut notes)?),
            };
            if let Some(slot) = new.get_mut(*i) {
                *slot = v;
            }
        }
        if new == old {
            continue;
        }
        if let Some((_, key, value)) = duplicate(&keys, &data, &new, Some(at))? {
            // A changed key that other rows refer to is refused for that first.
            check_key_change(cx, &t, &data, &old, &new)?;
            return Err(stop(
                cx.fail("duplicate_key", &[("key", &key), ("value", &value)]),
            ));
        }
        check_key_change(cx, &t, &data, &old, &new)?;
        check_references(cx, &t, &data, &new)?;
        if let Some(slot) = data.rows.get_mut(at) {
            *slot = new;
        }
        changed = changed.saturating_add(1);
    }
    let warnings = u64::try_from(notes.len()).unwrap_or(u64::MAX);
    let affected = if cx.req.session.client_found_rows {
        matched
    } else {
        changed
    };
    let mut answer = ok("write:update", affected, notes);
    answer.status_add |= selected.status;
    answer.ok.info = info(
        cx,
        &cx.spec.info.matched,
        &[
            ("matched", matched),
            ("changed", changed),
            ("warnings", warnings),
        ],
    );
    order_by_key(&mut data);
    commit(cx, &t, data, created, answer)
}

/// A referenced column that changes must have no row referring to its old value.
fn check_key_change(
    cx: &Cx<'_>,
    t: &Target,
    data: &TableData,
    old: &[Stored],
    new: &[Stored],
) -> Result<(), Stop> {
    let changed = cx.spec.foreign_keys.iter().any(|fk| {
        fk.database == t.database
            && fk.referenced_table == t.name
            && data
                .column(&fk.referenced_column)
                .is_some_and(|i| old.get(i) != new.get(i))
    });
    if changed {
        check_referenced(cx, t, data, old)?;
    }
    Ok(())
}

pub(crate) fn delete(cx: &Cx<'_>) -> Handled {
    run_delete(cx).unwrap_or_else(|h| *h)
}

fn run_delete(cx: &Cx<'_>) -> Result<Handled, Stop> {
    let mut cur = cx.cursor();
    if !cur.word("delete") {
        return Err(unhandled());
    }
    cur.word("low_priority");
    cur.word("quick");
    let ignore = cur.word("ignore");
    if !cur.word("from") || ignore {
        return Err(unhandled());
    }
    let (database, name) = cur.qualified().ok_or_else(unhandled)?;
    let t = target(cx, database, name, "DELETE", false)?;
    let mut data = load(cx, &t)?;
    let created = is_created(cx, &t);
    let selected = selection(cx, &t, &data, cur.rest())?;
    for &at in &selected.rows {
        let row = data.rows.get(at).ok_or_else(miss)?;
        check_referenced(cx, &t, &data, row)?;
    }
    let mut n = 0usize;
    data.rows.retain(|_| {
        let gone = selected.rows.contains(&n);
        n = n.saturating_add(1);
        !gone
    });
    let affected = u64::try_from(selected.rows.len()).unwrap_or(u64::MAX);
    let mut answer = ok("write:delete", affected, selected.notes);
    answer.status_add |= selected.status;
    commit(cx, &t, data, created, answer)
}

pub(crate) fn truncate(cx: &Cx<'_>) -> Handled {
    run_truncate(cx).unwrap_or_else(|h| *h)
}

fn run_truncate(cx: &Cx<'_>) -> Result<Handled, Stop> {
    let mut cur = cx.cursor();
    if !cur.word("truncate") {
        return Err(unhandled());
    }
    cur.word("table");
    let (database, name) = cur.qualified().ok_or_else(unhandled)?;
    if !cur.done() {
        return Err(unhandled());
    }
    let t = target(cx, database, name, "DROP", true)?;
    if checks_enabled(cx)
        && let Some(fk) = cx.spec.foreign_keys.iter().find(|fk| {
            fk.database == t.database
                && fk.referenced_table == t.name
                && fk.table != t.name
                && !matches!(
                    cx.view(&t.database, &fk.table),
                    View::Missing | View::NoDatabase
                )
        })
    {
        return Ok(cx.fail("fk_truncate", &fk_vars(fk)));
    }
    let created = is_created(cx, &t);
    let mut data = match cx.view(&t.database, &t.name) {
        // Emptied, whatever it held: the structure is enough.
        View::Session(s) if matches!(s.state, TableState::Opaque) => return Err(miss()),
        _ => load(cx, &t)?,
    };
    data.rows.clear();
    data.next_auto = 1;
    let mut answer = ok("write:truncate", 0, Vec::new());
    // Data definition ends the transaction.
    answer.effects.push(Effect::Commit);
    let mut catalog = cx.req.session.catalog.clone();
    catalog.forget_counter(&t.database, &t.name);
    catalog.put_table(SessionTable {
        database: t.database.clone(),
        name: t.name.clone(),
        created,
        state: TableState::Data(data),
    });
    answer.effects.push(store(catalog).ok_or_else(miss)?);
    Ok(Handled::one(answer))
}

/// Flags of a column as the wire shows it.
pub(crate) fn flags_of(c: &SessionColumn) -> u16 {
    let mut f = 0;
    if !c.nullable {
        f |= NOT_NULL;
        if c.default.is_none() && !c.auto_increment {
            f |= NO_DEFAULT_VALUE;
        }
    }
    if c.primary {
        f |= PRIMARY_KEY | PART_KEY;
    }
    if c.unique {
        f |= UNIQUE_KEY | PART_KEY;
    }
    if c.auto_increment {
        f |= AUTO_INCREMENT;
    }
    f
}

const NOT_NULL: u16 = 1;
const PRIMARY_KEY: u16 = 2;
const UNIQUE_KEY: u16 = 4;
const AUTO_INCREMENT: u16 = 512;
const NO_DEFAULT_VALUE: u16 = 4096;
const PART_KEY: u16 = 16384;
