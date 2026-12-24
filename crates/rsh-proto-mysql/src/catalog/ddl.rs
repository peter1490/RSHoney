//! `CREATE`, `DROP`, `ALTER` and `RENAME` of databases and tables. Only the structure is kept:
//! names, column definitions and the rows that were there.

use super::define::{self, Named};
use super::state::{
    MAX_COLUMNS, Note, NoteLevel, SessionColumn, SessionTable, TableData, TableState,
};
use super::value::parse_type;
use super::{Cursor, Cx, Handled, View, list, ok, store};
use crate::responder::{Effect, StatementResult};
use crate::sqltok::{Token, TokenKind};

/// Databases a session may create (the engine's own bound).
const MAX_DATABASES: usize = 32;
/// Status bit the server sets when a database is dropped.
const SERVER_STATUS_DB_DROPPED: u16 = 0x0100;

pub(crate) fn create(cx: &Cx<'_>) -> Handled {
    let mut cur = cx.cursor();
    cur.word("create");
    if cur.words(&["or", "replace"]) || cur.word("temporary") {
        return Handled::No;
    }
    if cur.any(&["database", "schema"]) {
        create_database(cx, cur)
    } else if cur.word("table") {
        create_table(cx, cur)
    } else {
        Handled::No
    }
}

pub(crate) fn drop(cx: &Cx<'_>) -> Handled {
    let mut cur = cx.cursor();
    cur.word("drop");
    if cur.word("temporary") {
        return Handled::No;
    }
    if cur.any(&["database", "schema"]) {
        drop_database(cx, cur)
    } else if cur.any(&["table", "tables"]) {
        drop_table(cx, cur)
    } else {
        Handled::No
    }
}

/// `IF NOT EXISTS`, `IF EXISTS`.
fn if_exists(cur: &mut Cursor<'_>, not: bool) -> bool {
    if not {
        cur.words(&["if", "not", "exists"])
    } else {
        cur.words(&["if", "exists"])
    }
}

fn ddl_ok(cx: &Cx<'_>, affected: u64, notes: Vec<Note>) -> StatementResult {
    let _ = cx;
    let mut r = ok("write:ddl", affected, notes);
    // Data definition ends the transaction.
    r.effects.push(Effect::Commit);
    r
}

fn create_database(cx: &Cx<'_>, mut cur: Cursor<'_>) -> Handled {
    let ine = if_exists(&mut cur, true);
    let name = match define::identifier(cx, &mut cur) {
        Ok((n, _)) => n,
        Err(h) => return *h,
    };
    if cx.access().is_none() {
        return Handled::No;
    }
    let name = cx.canonical(&name);
    if cx.is_ignore_case(&name) || !cx.may_write(&name) {
        return cx.deny_database(&name);
    }
    let notes = match define::database_options(cx, &mut cur) {
        Ok(n) => n,
        Err(h) => return *h,
    };
    if let Err(h) = define::check_name(cx, &name, Named::Database) {
        return *h;
    }
    let session = cx.req.session;
    if cx.database_exists(&name) {
        let vars = [("db", name.as_str())];
        return if ine {
            let mut notes = notes;
            notes.extend(cx.note(NoteLevel::Note, "database_exists", &vars));
            Handled::one(ddl_ok(cx, 1, notes))
        } else {
            cx.fail("database_exists", &vars)
        };
    }
    if session.created_databases.len() >= MAX_DATABASES || cx.spec.system_databases.contains(&name)
    {
        return Handled::Miss;
    }
    let mut r = ddl_ok(cx, 1, notes);
    r.effects.push(Effect::CreateDatabase(name));
    Handled::one(r)
}

fn drop_database(cx: &Cx<'_>, mut cur: Cursor<'_>) -> Handled {
    let ife = if_exists(&mut cur, false);
    let Some(name) = cur.ident() else {
        return Handled::No;
    };
    if !cur.done() || cx.access().is_none() {
        return Handled::No;
    }
    let name = cx.canonical(&name);
    if cx.is_ignore_case(&name) || !cx.may_write(&name) {
        return cx.deny_database(&name);
    }
    if name == "mysql" {
        return cx.fail("system_schema", &[("db", &name)]);
    }
    if cx.spec.system_databases.contains(&name) {
        return Handled::Miss;
    }
    if !cx.database_exists(&name) {
        let vars = [("db", name.as_str())];
        return if ife {
            let notes = cx
                .note(NoteLevel::Note, "database_missing", &vars)
                .into_iter()
                .collect();
            let mut r = ddl_ok(cx, 0, notes);
            r.status_add |= SERVER_STATUS_DB_DROPPED;
            Handled::one(r)
        } else {
            cx.fail("database_missing", &vars)
        };
    }
    let tables = u64::try_from(cx.table_names(&name).len()).unwrap_or(u64::MAX);
    let mut catalog = cx.req.session.catalog.clone();
    catalog.tables.retain(|t| t.database != name);
    let Some(stored) = store(catalog) else {
        return Handled::Miss;
    };
    let mut r = ddl_ok(cx, tables, Vec::new());
    r.status_add |= SERVER_STATUS_DB_DROPPED;
    r.effects.push(Effect::DropDatabase(name));
    r.effects.push(stored);
    Handled::one(r)
}

/// The database of a table name of a definition statement, checked for `command`.
fn resolve(
    cx: &Cx<'_>,
    database: Option<String>,
    name: &str,
    command: &str,
) -> Result<String, Box<Handled>> {
    let Some(database) = database.or_else(|| cx.req.session.database.clone()) else {
        return Err(Box::new(cx.no_database()));
    };
    if cx.access().is_none() {
        return Err(Box::new(Handled::No));
    }
    let database = cx.canonical(&database);
    if cx.is_ignore_case(&database) {
        return Err(Box::new(cx.deny_database(&database)));
    }
    if !cx.may_write(&database) {
        return Err(Box::new(cx.deny_table(command, name)));
    }
    Ok(database)
}

/// `[db.]name` of a table that is to be made.
fn new_name(cx: &Cx<'_>, cur: &mut Cursor<'_>) -> Result<(Option<String>, String), define::Stop> {
    let (first, _) = define::identifier(cx, cur)?;
    if cur.punct(".") {
        let (name, _) = define::identifier(cx, cur)?;
        return Ok((Some(first), name));
    }
    Ok((None, first))
}

/// A system database a session may make tables in.
fn writable(cx: &Cx<'_>, database: &str) -> bool {
    !cx.spec.system_databases.iter().any(|d| d == database)
        || cx
            .spec
            .writable_system_databases
            .iter()
            .any(|d| d == database)
}

fn create_table(cx: &Cx<'_>, cur: Cursor<'_>) -> Handled {
    run_create_table(cx, cur).unwrap_or_else(|h| *h)
}

fn run_create_table(cx: &Cx<'_>, mut cur: Cursor<'_>) -> Result<Handled, define::Stop> {
    let ine = if_exists(&mut cur, true);
    let (database, name) = new_name(cx, &mut cur)?;
    let database = resolve(cx, database, &name, "CREATE")?;
    // `LIKE t`, `(LIKE t)`; otherwise the definition is read before anything is looked up.
    let mut like = cur;
    let parenthesised = like.punct("(");
    let mut source = None;
    let mut parsed = None;
    if like.word("like") {
        let Some((from_db, from)) = like.qualified() else {
            return Ok(Handled::No);
        };
        if (parenthesised && !like.punct(")")) || !like.done() {
            return Ok(Handled::No);
        }
        source = Some((from_db, from));
    } else {
        let Some(inner) = cur.group() else {
            return Ok(Handled::Miss);
        };
        let body = define::body(cx, inner)?;
        let options = define::options(cx, &mut cur)?;
        parsed = Some((body, options));
    }
    if !cx.database_exists(&database) {
        return Ok(cx.fail("unknown_database", &[("db", &database)]));
    }
    if !matches!(cx.view(&database, &name), View::Missing) {
        let vars = [("table", name.as_str())];
        return Ok(if ine {
            let mut notes = Vec::new();
            if let Some((body, options)) = parsed {
                notes.extend(body.notes);
                notes.extend(options.notes);
            }
            notes.extend(cx.note(NoteLevel::Note, "table_exists", &vars));
            Handled::one(ddl_ok(cx, 0, notes))
        } else {
            cx.fail("table_exists", &vars)
        });
    }
    if !writable(cx, &database) {
        return Ok(Handled::Miss);
    }
    define::check_name(cx, &name, Named::Table)?;
    let (data, notes) = if let Some((from_db, from)) = source {
        let from_db = match from_db.or_else(|| cx.req.session.database.clone()) {
            Some(d) => cx.canonical(&d),
            None => return Ok(cx.no_database()),
        };
        if matches!(cx.view(&from_db, &from), View::Missing | View::NoDatabase) {
            return Ok(cx.fail("no_such_table", &[("db", &from_db), ("table", &from)]));
        }
        let Some(mut data) = cx.data(&from_db, &from) else {
            return Ok(Handled::Miss);
        };
        data.rows.clear();
        data.next_auto = 1;
        (data, Vec::new())
    } else {
        let Some((body, options)) = parsed else {
            return Ok(Handled::Miss);
        };
        let mut notes = body.notes.clone();
        notes.extend(options.notes.iter().cloned());
        let seen = body.notes.len();
        let checked = define::check(cx, body, &options)?;
        let comment_limit = cx.spec.limits.table_comment;
        if options.comment > comment_limit {
            let max = comment_limit.to_string();
            return Ok(cx.fail("table_comment_too_long", &[("table", &name), ("max", &max)]));
        }
        notes.extend(checked.notes.into_iter().skip(seen));
        (
            TableData {
                columns: checked.columns,
                rows: Vec::new(),
                next_auto: options.next_auto,
                renderable: checked.renderable,
            },
            notes,
        )
    };
    let mut catalog = cx.req.session.catalog.clone();
    let made = name.clone();
    catalog.put_table(SessionTable {
        database,
        name,
        created: true,
        state: TableState::Data(data),
    });
    let Some(stored) = store(catalog) else {
        return Ok(Handled::Miss);
    };
    let mut r = ddl_ok(cx, 0, notes);
    r.effects.push(Effect::CreateTable(made));
    r.effects.push(stored);
    Ok(Handled::one(r))
}

fn drop_table(cx: &Cx<'_>, mut cur: Cursor<'_>) -> Handled {
    let ife = if_exists(&mut cur, false);
    let mut names = Vec::new();
    loop {
        let Some(n) = cur.qualified() else {
            return Handled::No;
        };
        names.push(n);
        if !cur.punct(",") {
            break;
        }
        if names.len() >= super::state::MAX_TABLES {
            return Handled::Miss;
        }
    }
    cur.any(&["restrict", "cascade"]);
    if !cur.done() {
        return Handled::No;
    }
    let mut found = Vec::new();
    let mut missing = Vec::new();
    for (database, name) in names {
        let database = match resolve(cx, database, &name, "DROP") {
            Ok(d) => d,
            Err(h) => return *h,
        };
        if matches!(cx.view(&database, &name), View::Missing | View::NoDatabase) {
            missing.push(format!("{database}.{name}"));
        } else if cx.spec.system_databases.contains(&database)
            && !matches!(cx.view(&database, &name), View::Session(t) if t.created)
        {
            return Handled::Miss;
        } else {
            found.push((database, name));
        }
    }
    let mut notes = Vec::new();
    if !missing.is_empty() {
        if !ife {
            return cx.fail("unknown_table", &[("table", &missing.join(","))]);
        }
        notes = missing
            .iter()
            .take(super::state::MAX_NOTES)
            .filter_map(|m| cx.note(NoteLevel::Note, "unknown_table", &[("table", m)]))
            .collect();
    }
    let checks = !cx
        .req
        .session
        .variable(&cx.spec.foreign_key_variable)
        .is_some_and(|v| v.eq_ignore_ascii_case("off") || v == "0");
    if checks {
        for (database, name) in &found {
            let blocking = cx.spec.foreign_keys.iter().find(|fk| {
                &fk.database == database
                    && &fk.referenced_table == name
                    && !found.iter().any(|(d, t)| d == database && *t == fk.table)
                    && !matches!(
                        cx.view(database, &fk.table),
                        View::Missing | View::NoDatabase
                    )
            });
            if let Some(fk) = blocking {
                return cx.fail(
                    "fk_drop",
                    &[
                        ("referenced", &fk.referenced_table),
                        ("name", &fk.name),
                        ("table", &fk.table),
                    ],
                );
            }
        }
    }
    let mut catalog = cx.req.session.catalog.clone();
    let mut gone = Vec::new();
    for (database, name) in found {
        gone.push(name.clone());
        catalog.forget_counter(&database, &name);
        let recorded = cx.recorded_names(&database).contains(&name);
        if !recorded && matches!(catalog.table(&database, &name), Some(t) if t.created) {
            catalog.remove_table(&database, &name);
        } else {
            catalog.put_table(SessionTable {
                database,
                name,
                created: false,
                state: TableState::Dropped,
            });
        }
    }
    let Some(stored) = store(catalog) else {
        return Handled::Miss;
    };
    let mut r = ddl_ok(cx, 0, notes);
    r.effects.extend(gone.into_iter().map(Effect::DropTable));
    r.effects.push(stored);
    Handled::one(r)
}

/// Whether a table takes part in a foreign key.
fn in_foreign_key(cx: &Cx<'_>, database: &str, name: &str) -> bool {
    cx.spec
        .foreign_keys
        .iter()
        .any(|fk| fk.database == database && (fk.table == name || fk.referenced_table == name))
}

/// Moves a table to another name; `None` when the reference's outcome is not known.
fn moved(
    cx: &Cx<'_>,
    catalog: &mut super::state::Catalog,
    database: &str,
    from: &str,
    to: &str,
) -> Option<()> {
    if in_foreign_key(cx, database, from) || in_foreign_key(cx, database, to) {
        return None;
    }
    // The catalog being built is what the next name of the statement sees.
    let data = match catalog.table(database, from) {
        Some(t) => match &t.state {
            TableState::Data(d) => d.clone(),
            _ => return None,
        },
        None => cx.data(database, from)?,
    };
    if matches!(catalog.table(database, from), Some(t) if t.created) {
        catalog.remove_table(database, from);
    } else {
        catalog.put_table(SessionTable {
            database: database.to_owned(),
            name: from.to_owned(),
            created: false,
            state: TableState::Dropped,
        });
    }
    catalog.forget_counter(database, from);
    catalog.put_table(SessionTable {
        database: database.to_owned(),
        name: to.to_owned(),
        created: true,
        state: TableState::Data(data),
    });
    Some(())
}

/// `RENAME TABLE a TO b, …`.
pub(crate) fn rename(cx: &Cx<'_>) -> Handled {
    let mut cur = cx.cursor();
    if !cur.words(&["rename", "table"]) {
        return Handled::No;
    }
    let mut catalog = cx.req.session.catalog.clone();
    let mut exists: std::collections::BTreeMap<(String, String), bool> = Default::default();
    loop {
        let Some((from_db, from)) = cur.qualified() else {
            return Handled::No;
        };
        if !cur.word("to") {
            return Handled::No;
        }
        let Some((to_db, to)) = cur.qualified() else {
            return Handled::No;
        };
        let database = match resolve(cx, from_db, &from, "ALTER") {
            Ok(d) => d,
            Err(h) => return *h,
        };
        let to_database = match resolve(cx, to_db, &to, "CREATE") {
            Ok(d) => d,
            Err(h) => return *h,
        };
        let own = matches!(cx.view(&database, &from), View::Session(t) if t.created);
        if database != to_database || (cx.spec.system_databases.contains(&database) && !own) {
            return Handled::Miss;
        }
        let present = |n: &str, exists: &std::collections::BTreeMap<(String, String), bool>| {
            exists
                .get(&(database.clone(), n.to_owned()))
                .copied()
                .unwrap_or_else(|| {
                    !matches!(cx.view(&database, n), View::Missing | View::NoDatabase)
                })
        };
        if !present(&from, &exists) {
            return cx.fail("no_such_table", &[("db", &database), ("table", &from)]);
        }
        if present(&to, &exists) {
            return cx.fail("table_exists", &[("table", &to)]);
        }
        if moved(cx, &mut catalog, &database, &from, &to).is_none() {
            return Handled::Miss;
        }
        exists.insert((database.clone(), from), false);
        exists.insert((database, to), true);
        if !cur.punct(",") {
            break;
        }
        if exists.len() > super::state::MAX_TABLES {
            return Handled::Miss;
        }
    }
    if !cur.done() {
        return Handled::No;
    }
    let Some(stored) = store(catalog) else {
        return Handled::Miss;
    };
    let mut r = ddl_ok(cx, 0, Vec::new());
    r.effects.push(stored);
    Handled::one(r)
}

/// What a row of a column added with `NOT NULL` and no default holds.
pub(crate) fn implicit_value(c: &SessionColumn) -> Option<String> {
    let (base, args, _) = parse_type(&c.ty);
    Some(match base {
        "tinyint" | "smallint" | "mediumint" | "int" | "bigint" | "float" | "double" => "0".into(),
        "decimal" => {
            let scale = args.get(1).copied().unwrap_or(0).min(30) as usize;
            if scale == 0 {
                "0".into()
            } else {
                format!("0.{}", "0".repeat(scale))
            }
        }
        "char" | "varchar" | "tinytext" | "text" | "mediumtext" | "longtext" | "varbinary"
        | "tinyblob" | "blob" | "mediumblob" | "longblob" => String::new(),
        "binary" => "\0".repeat(args.first().copied().unwrap_or(1).min(255) as usize),
        "datetime" | "timestamp" => "0000-00-00 00:00:00".into(),
        "date" => "0000-00-00".into(),
        "time" => "00:00:00".into(),
        "year" => "0000".into(),
        "json" => "null".into(),
        "enum" => c.ty.strip_prefix("enum('")?.split('\'').next()?.to_owned(),
        _ => return None,
    })
}

enum Change {
    Add(SessionColumn),
    DropColumn(String),
    AutoIncrement(u64),
}

/// The actions of an `ALTER TABLE` this module reads; `None` for any other.
fn changes(cx: &Cx<'_>, rest: &[Token]) -> Result<(Vec<Change>, Vec<Note>), define::Stop> {
    let mut out = Vec::new();
    let mut notes = Vec::new();
    let unhandled = || Box::new(Handled::No);
    for item in list(rest) {
        let mut cur = cx.cursor().over(item);
        if cur.word("add") {
            let explicit = cur.word("column");
            let other = ["index", "key", "primary", "unique", "constraint", "foreign"];
            if !explicit
                && other
                    .iter()
                    .any(|w| cur.peek().is_some_and(|t| t.is_word(w)))
            {
                return Err(unhandled());
            }
            if let Some(t) = cur.peek()
                && t.kind == TokenKind::Word
                && cx.is_reserved(&t.value)
            {
                return Err(Box::new(cx.syntax_at(t)));
            }
            let body = define::body(cx, cur.rest())?;
            notes.extend(body.notes.iter().cloned());
            let seen = body.notes.len();
            let checked = define::check(cx, body, &define::Options::default())?;
            notes.extend(checked.notes.iter().skip(seen).cloned());
            let mut columns = checked.columns.into_iter();
            let (Some(c), None) = (columns.next(), columns.next()) else {
                return Err(unhandled());
            };
            // A column said to be more than it is kept as is not added.
            if c.primary || c.unique || c.auto_increment || !checked.renderable {
                return Err(unhandled());
            }
            out.push(Change::Add(c));
        } else if cur.word("drop") {
            let explicit = cur.word("column");
            let other = ["index", "key", "primary", "constraint", "foreign", "check"];
            if !explicit
                && other
                    .iter()
                    .any(|w| cur.peek().is_some_and(|t| t.is_word(w)))
            {
                return Err(unhandled());
            }
            let name = cur.ident().ok_or_else(unhandled)?;
            if !cur.done() {
                return Err(unhandled());
            }
            out.push(Change::DropColumn(name));
        } else if cur.word("auto_increment") {
            if cur.peek().is_some_and(|t| t.value == "=") {
                cur.advance();
            }
            let n = cur.advance().and_then(|t| t.value.parse().ok());
            if !cur.done() {
                return Err(unhandled());
            }
            out.push(Change::AutoIncrement(n.ok_or_else(unhandled)?));
        } else if cur.peek().is_some_and(|t| t.is_word("engine")) {
            // Only the refusal of an unknown engine is worked out.
            define::options(cx, &mut cur)?;
            return Err(unhandled());
        } else {
            return Err(unhandled());
        }
    }
    if out.len() > MAX_COLUMNS {
        return Err(unhandled());
    }
    Ok((out, notes))
}

pub(crate) fn alter(cx: &Cx<'_>) -> Handled {
    let mut cur = cx.cursor();
    if !cur.words(&["alter", "table"]) {
        return Handled::No;
    }
    let Some((database, name)) = cur.qualified() else {
        return Handled::No;
    };
    let database = match resolve(cx, database, &name, "ALTER") {
        Ok(d) => d,
        Err(h) => return *h,
    };
    if !cx.database_exists(&database) {
        return cx.fail("unknown_database", &[("db", &database)]);
    }
    if matches!(cx.view(&database, &name), View::Missing) {
        return cx.fail("no_such_table", &[("db", &database), ("table", &name)]);
    }
    let own = matches!(cx.view(&database, &name), View::Session(t) if t.created);
    if cx.spec.system_databases.contains(&database) && !own {
        return Handled::No;
    }
    // `RENAME [TO|AS] name`.
    let mut renaming = cur;
    if renaming.word("rename") {
        renaming.any(&["to", "as"]);
        if let Some((to_db, to)) = renaming.qualified()
            && renaming.done()
        {
            let to_database = match resolve(cx, to_db.or(Some(database.clone())), &to, "CREATE") {
                Ok(d) => d,
                Err(h) => return *h,
            };
            if to_database != database {
                return Handled::Miss;
            }
            if to != name && !matches!(cx.view(&database, &to), View::Missing) {
                return cx.fail("table_exists", &[("table", &to)]);
            }
            let mut catalog = cx.req.session.catalog.clone();
            if moved(cx, &mut catalog, &database, &name, &to).is_none() {
                return Handled::Miss;
            }
            let Some(stored) = store(catalog) else {
                return Handled::Miss;
            };
            let mut r = ddl_ok(cx, 0, Vec::new());
            r.effects.push(stored);
            return Handled::one(r);
        }
        return Handled::No;
    }
    let (changes, notes) = match changes(cx, cur.rest()) {
        Ok(c) => c,
        Err(h) => return *h,
    };
    let Some(mut data) = cx.data(&database, &name) else {
        return Handled::Miss;
    };
    let created = matches!(cx.view(&database, &name), View::Session(s) if s.created);
    for change in changes {
        match change {
            Change::Add(c) => {
                if data.column(&c.name).is_some() {
                    return cx.fail("duplicate_column", &[("column", &c.name)]);
                }
                if data.columns.len() >= MAX_COLUMNS {
                    return Handled::Miss;
                }
                let value = match &c.default {
                    Some(d) if !d.eq_ignore_ascii_case("current_timestamp") => {
                        Some(d.clone().into_bytes())
                    }
                    Some(_) => return Handled::Miss,
                    None if c.nullable => None,
                    // The strict modes refuse the zero date a filled table would need.
                    None if !data.rows.is_empty()
                        && matches!(parse_type(&c.ty).0, "datetime" | "date") =>
                    {
                        let (kind, value) = match parse_type(&c.ty).0 {
                            "date" => ("date", "0000-00-00"),
                            _ => ("datetime", "0000-00-00 00:00:00"),
                        };
                        return cx.fail(
                            "incorrect_datetime",
                            &[
                                ("type", kind),
                                ("value", value),
                                ("column", &c.name),
                                ("row", "1"),
                            ],
                        );
                    }
                    None => match implicit_value(&c) {
                        Some(v) => Some(v.into_bytes()),
                        None => return Handled::Miss,
                    },
                };
                data.columns.push(c);
                for row in &mut data.rows {
                    row.push(value.clone());
                }
            }
            Change::DropColumn(column) => {
                let Some(i) = data.column(&column) else {
                    return cx.fail("cant_drop", &[("column", &column)]);
                };
                let foreign = cx.spec.foreign_keys.iter().any(|fk| {
                    fk.database == database
                        && ((fk.table == name && fk.column.eq_ignore_ascii_case(&column))
                            || (fk.referenced_table == name
                                && fk.referenced_column.eq_ignore_ascii_case(&column)))
                });
                if foreign || data.columns.len() == 1 {
                    return Handled::Miss;
                }
                data.columns.remove(i);
                for row in &mut data.rows {
                    if i < row.len() {
                        row.remove(i);
                    }
                }
            }
            Change::AutoIncrement(n) => data.next_auto = n.max(data.next_auto),
        }
    }
    let count = u64::try_from(notes.len()).unwrap_or(u64::MAX);
    let mut catalog = cx.req.session.catalog.clone();
    catalog.put_table(SessionTable {
        database,
        name,
        created,
        state: TableState::Data(data),
    });
    let Some(stored) = store(catalog) else {
        return Handled::Miss;
    };
    let mut r = ddl_ok(cx, 0, notes);
    r.ok.info = cx.spec.info.records.render(&|n, _| match n {
        "records" | "duplicates" => Some("0".into()),
        "warnings" => Some(count.to_string()),
        _ => None,
    });
    r.effects.push(stored);
    Handled::one(r)
}
