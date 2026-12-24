//! `CREATE`, `DROP`, `ALTER` and `RENAME` of databases and tables. Only the structure is kept:
//! names, column definitions and the rows that were there.

use super::state::{
    MAX_COLUMNS, Note, NoteLevel, SessionColumn, SessionTable, TableData, TableState,
};
use super::value::{self, Literal, parse_type};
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
    let Some(name) = cur.ident() else {
        return Handled::No;
    };
    // Character set, collation and encryption options change nothing kept here.
    while !cur.done() {
        cur.word("default");
        let option =
            cur.words(&["character", "set"]) || cur.any(&["charset", "collate", "encryption"]);
        if !option {
            return Handled::No;
        }
        if cur.peek().is_some_and(|t| t.value == "=") {
            cur.advance();
        }
        if cur.advance().is_none() {
            return Handled::No;
        }
    }
    if cx.access().is_none() {
        return Handled::No;
    }
    let name = cx.canonical(&name);
    if cx.is_ignore_case(&name) || !cx.may_write(&name) {
        return cx.deny_database(&name);
    }
    let session = cx.req.session;
    if cx.database_exists(&name) {
        let vars = [("db", name.as_str())];
        return if ine {
            let notes = cx
                .note(NoteLevel::Note, "database_exists", &vars)
                .into_iter()
                .collect();
            Handled::one(ddl_ok(cx, 1, notes))
        } else {
            cx.fail("database_exists", &vars)
        };
    }
    if session.created_databases.len() >= MAX_DATABASES || cx.spec.system_databases.contains(&name)
    {
        return Handled::Miss;
    }
    let mut r = ddl_ok(cx, 1, Vec::new());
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

/// The type of a column definition as `SHOW COLUMNS` writes it, whether it warns, and
/// whether it was `SERIAL`.
fn column_type(cur: &mut Cursor<'_>) -> Option<(String, bool, bool)> {
    let t = cur.advance().filter(|t| t.kind == TokenKind::Word)?;
    let mut base = match t.value.as_str() {
        "integer" => "int",
        "numeric" | "fixed" => "decimal",
        "real" => "double",
        "bool" | "boolean" => return Some(("tinyint(1)".into(), false, false)),
        "serial" => return Some(("bigint unsigned".into(), false, true)),
        b @ ("tinyint" | "smallint" | "mediumint" | "int" | "bigint" | "decimal" | "float"
        | "double" | "varchar" | "char" | "tinytext" | "text" | "mediumtext" | "longtext"
        | "blob" | "mediumblob" | "longblob" | "datetime" | "timestamp" | "date" | "time"
        | "year" | "json" | "bit" | "binary" | "varbinary" | "enum") => b,
        _ => return None,
    }
    .to_owned();
    if base == "double" {
        cur.word("precision");
    }
    let mut args: Vec<String> = Vec::new();
    if let Some(inner) = cur.group() {
        for item in list(inner) {
            match item {
                [n] if n.kind == TokenKind::Number && base != "enum" => {
                    n.value.parse::<u32>().ok()?;
                    args.push(n.value.clone());
                }
                [s] if s.kind == TokenKind::String && base == "enum" => {
                    args.push(format!("'{}'", s.value.replace('\'', "''")));
                }
                _ => return None,
            }
        }
    }
    let unsigned = cur.word("unsigned");
    if cur.word("zerofill") {
        return None;
    }
    cur.word("signed");
    let integer = matches!(
        base.as_str(),
        "tinyint" | "smallint" | "mediumint" | "int" | "bigint"
    );
    let mut warns = false;
    match base.as_str() {
        _ if integer => {
            if !args.is_empty() {
                // A display width is dropped (with a warning), `tinyint(1)` aside.
                if base == "tinyint" && args == ["1"] {
                    base = "tinyint(1)".into();
                } else {
                    warns = true;
                }
                args.clear();
            }
        }
        "decimal" => {
            if args.is_empty() {
                args.push("10".into());
            }
            if args.len() == 1 {
                args.push("0".into());
            }
        }
        "char" | "binary" | "bit" if args.is_empty() => args.push("1".into()),
        "varchar" | "varbinary" | "enum" if args.is_empty() => return None,
        "float" | "double" | "year" | "datetime" | "timestamp" | "time" | "text" | "blob"
            if !args.is_empty() =>
        {
            return None;
        }
        _ => {}
    }
    let mut out = base;
    if !args.is_empty() {
        out = format!("{out}({})", args.join(","));
    }
    if unsigned {
        out.push_str(" unsigned");
    }
    Some((out, warns, false))
}

/// One column definition. `None`: not a definition this module reads.
fn column(cx: &Cx<'_>, item: &[Token]) -> Option<(SessionColumn, bool)> {
    let mut cur = cx.cursor().over(item);
    let name = cur.ident()?;
    let (ty, warns, serial) = column_type(&mut cur)?;
    let mut c = SessionColumn {
        name,
        ty,
        nullable: !serial,
        primary: false,
        unique: serial,
        default: None,
        auto_increment: serial,
    };
    while !cur.done() {
        if cur.words(&["not", "null"]) {
            c.nullable = false;
        } else if cur.word("null") {
        } else if cur.word("auto_increment") {
            c.auto_increment = true;
        } else if cur.words(&["primary", "key"]) || cur.word("key") {
            c.primary = true;
            c.nullable = false;
        } else if cur.word("unique") {
            cur.word("key");
            c.unique = true;
        } else if cur.word("comment") {
            cur.advance().filter(|t| t.kind == TokenKind::String)?;
        } else if cur.word("collate") || cur.words(&["character", "set"]) {
            cur.advance()?;
        } else if cur.word("default") {
            c.default = match value::literal(&mut cur)? {
                Literal::Null => None,
                Literal::Text(t) | Literal::Number(t) => Some(t),
                Literal::Now => Some("CURRENT_TIMESTAMP".into()),
                Literal::Default => return None,
            };
        } else {
            return None;
        }
    }
    Some((c, warns))
}

/// What a `CREATE TABLE` body describes.
struct Body {
    columns: Vec<SessionColumn>,
    warnings: usize,
    /// Nothing was said that the columns do not keep.
    renderable: bool,
}

/// An item of a definition says something `SessionColumn` does not keep.
fn says_more(item: &[Token]) -> bool {
    item.iter().any(|t| {
        ["comment", "collate", "character", "charset"]
            .iter()
            .any(|w| t.is_word(w))
    })
}

fn body(cx: &Cx<'_>, inner: &[Token]) -> Result<Body, Box<Handled>> {
    let mut out = Body {
        columns: Vec::new(),
        warnings: 0,
        renderable: true,
    };
    let mut keys: Vec<(bool, String)> = Vec::new();
    for item in list(inner) {
        let mut cur = cx.cursor().over(item);
        let primary = cur.words(&["primary", "key"]);
        if primary || cur.word("unique") {
            let mut key_name = None;
            if !primary {
                cur.any(&["key", "index"]);
                if !cur.peek().is_some_and(|t| t.is_punct("(")) {
                    key_name = cur.ident();
                }
            }
            let names = cur.group().ok_or_else(|| Box::new(Handled::Miss))?;
            let parts = list(names);
            if !primary && parts.len() != 1 {
                return Err(Box::new(Handled::Miss));
            }
            for part in parts {
                let mut c = cur.over(part);
                let name = c.ident().ok_or_else(|| Box::new(Handled::Miss))?;
                // A key under another name than its column's is not kept.
                if key_name.as_ref().is_some_and(|k| *k != name) {
                    out.renderable = false;
                }
                keys.push((primary, name));
            }
            if !cur.done() {
                return Err(Box::new(Handled::Miss));
            }
            continue;
        }
        let (c, warns) = column(cx, item).ok_or_else(|| Box::new(Handled::Miss))?;
        if out
            .columns
            .iter()
            .any(|o| o.name.eq_ignore_ascii_case(&c.name))
        {
            return Err(Box::new(
                cx.fail("duplicate_column", &[("column", &c.name)]),
            ));
        }
        out.warnings = out.warnings.saturating_add(usize::from(warns));
        out.renderable &= !says_more(item);
        out.columns.push(c);
        if out.columns.len() > MAX_COLUMNS {
            return Err(Box::new(Handled::Miss));
        }
    }
    for (primary, name) in keys {
        let c = out
            .columns
            .iter_mut()
            .find(|c| c.name.eq_ignore_ascii_case(&name))
            .ok_or_else(|| Box::new(Handled::Miss))?;
        if primary {
            c.primary = true;
            c.nullable = false;
        } else {
            c.unique = true;
        }
    }
    if out.columns.is_empty() {
        return Err(Box::new(Handled::Miss));
    }
    // The order of a key over several columns is not kept.
    out.renderable &= out.columns.iter().filter(|c| c.primary).count() <= 1;
    let autos = out.columns.iter().filter(|c| c.auto_increment).count();
    if autos > 1
        || out
            .columns
            .iter()
            .any(|c| c.auto_increment && !c.primary && !c.unique)
    {
        return Err(Box::new(cx.fail("auto_key", &[])));
    }
    // `SERIAL` alone is the primary key, as the reference shows it.
    if !out.columns.iter().any(|c| c.primary)
        && let Some(c) = out
            .columns
            .iter_mut()
            .find(|c| c.unique && c.auto_increment && !c.nullable)
    {
        c.primary = true;
        c.unique = false;
    }
    Ok(out)
}

/// Table options after the column list: the next id, and whether they are the server's own
/// defaults.
fn options(cur: &mut Cursor<'_>) -> Option<(u64, bool)> {
    let mut next_auto = 1;
    let mut plain = true;
    while !cur.done() {
        cur.punct(",");
        cur.word("default");
        let auto = cur.word("auto_increment");
        let engine = cur.word("engine");
        let charset = cur.words(&["character", "set"]) || cur.word("charset");
        let option = auto || engine || charset || cur.any(&["collate", "comment", "row_format"]);
        if !option {
            return None;
        }
        if cur.peek().is_some_and(|t| t.value == "=") {
            cur.advance();
        }
        let value = cur.advance()?;
        if auto {
            next_auto = value.value.parse().ok()?;
        } else {
            plain &= (engine && value.value.eq_ignore_ascii_case("innodb"))
                || (charset && value.value.eq_ignore_ascii_case("utf8mb4"));
        }
    }
    Some((next_auto, plain))
}

fn create_table(cx: &Cx<'_>, mut cur: Cursor<'_>) -> Handled {
    let ine = if_exists(&mut cur, true);
    let Some((database, name)) = cur.qualified() else {
        return Handled::No;
    };
    let database = match resolve(cx, database, &name, "CREATE") {
        Ok(d) => d,
        Err(h) => return *h,
    };
    if !cx.database_exists(&database) {
        return cx.fail("unknown_database", &[("db", &database)]);
    }
    if !matches!(cx.view(&database, &name), View::Missing) {
        let vars = [("table", name.as_str())];
        return if ine {
            let notes = cx
                .note(NoteLevel::Note, "table_exists", &vars)
                .into_iter()
                .collect();
            Handled::one(ddl_ok(cx, 0, notes))
        } else {
            cx.fail("table_exists", &vars)
        };
    }
    if cx.spec.system_databases.contains(&database) {
        return Handled::Miss;
    }
    // `LIKE t`, `(LIKE t)`.
    let mut like = cur;
    let parenthesised = like.punct("(");
    let (data, warnings) = if like.word("like") {
        let Some((from_db, from)) = like.qualified() else {
            return Handled::No;
        };
        if (parenthesised && !like.punct(")")) || !like.done() {
            return Handled::No;
        }
        let from_db = match from_db.or_else(|| cx.req.session.database.clone()) {
            Some(d) => cx.canonical(&d),
            None => return cx.no_database(),
        };
        if matches!(cx.view(&from_db, &from), View::Missing | View::NoDatabase) {
            return cx.fail("no_such_table", &[("db", &from_db), ("table", &from)]);
        }
        let Some(mut data) = cx.data(&from_db, &from) else {
            return Handled::Miss;
        };
        data.rows.clear();
        data.next_auto = 1;
        (data, 0)
    } else {
        let Some(inner) = cur.group() else {
            return Handled::Miss;
        };
        let b = match body(cx, inner) {
            Ok(b) => b,
            Err(h) => return *h,
        };
        let Some((next_auto, plain)) = options(&mut cur) else {
            return Handled::Miss;
        };
        (
            TableData {
                columns: b.columns,
                rows: Vec::new(),
                next_auto: next_auto.max(1),
                renderable: b.renderable && plain,
            },
            b.warnings,
        )
    };
    let notes: Vec<Note> = std::iter::repeat_n((), warnings.min(super::state::MAX_NOTES))
        .filter_map(|()| cx.note(NoteLevel::Warning, "display_width", &[]))
        .collect();
    let mut catalog = cx.req.session.catalog.clone();
    let made = name.clone();
    catalog.put_table(SessionTable {
        database,
        name,
        created: true,
        state: TableState::Data(data),
    });
    let Some(stored) = store(catalog) else {
        return Handled::Miss;
    };
    let mut r = ddl_ok(cx, 0, notes);
    r.effects.push(Effect::CreateTable(made));
    r.effects.push(stored);
    Handled::one(r)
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
        } else if cx.spec.system_databases.contains(&database) {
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
        if database != to_database || cx.spec.system_databases.contains(&database) {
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
fn implicit_value(c: &SessionColumn) -> Option<String> {
    let (base, args, _) = parse_type(&c.ty);
    Some(match base {
        "tinyint" | "smallint" | "mediumint" | "int" | "bigint" => "0".into(),
        "decimal" => {
            let scale = args.get(1).copied().unwrap_or(0).min(30) as usize;
            if scale == 0 {
                "0".into()
            } else {
                format!("0.{}", "0".repeat(scale))
            }
        }
        "char" | "varchar" | "tinytext" | "text" | "mediumtext" | "longtext" => String::new(),
        "datetime" | "timestamp" => "0000-00-00 00:00:00".into(),
        "date" => "0000-00-00".into(),
        _ => return None,
    })
}

enum Change {
    Add(SessionColumn),
    DropColumn(String),
    AutoIncrement(u64),
}

/// The actions of an `ALTER TABLE` this module reads; `None` for any other.
fn changes(cx: &Cx<'_>, rest: &[Token]) -> Option<(Vec<Change>, usize)> {
    let mut out = Vec::new();
    let mut warnings = 0usize;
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
                return None;
            }
            let (c, warns) = column(cx, cur.rest())?;
            // A column said to be more than it is kept as is not added.
            if c.primary || c.unique || c.auto_increment || says_more(cur.rest()) {
                return None;
            }
            warnings = warnings.saturating_add(usize::from(warns));
            out.push(Change::Add(c));
        } else if cur.word("drop") {
            let explicit = cur.word("column");
            let other = ["index", "key", "primary", "constraint", "foreign", "check"];
            if !explicit
                && other
                    .iter()
                    .any(|w| cur.peek().is_some_and(|t| t.is_word(w)))
            {
                return None;
            }
            let name = cur.ident()?;
            if !cur.done() {
                return None;
            }
            out.push(Change::DropColumn(name));
        } else if cur.word("auto_increment") {
            if cur.peek().is_some_and(|t| t.value == "=") {
                cur.advance();
            }
            let n = cur.advance()?.value.parse().ok()?;
            if !cur.done() {
                return None;
            }
            out.push(Change::AutoIncrement(n));
        } else {
            return None;
        }
    }
    (out.len() <= MAX_COLUMNS).then_some((out, warnings))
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
    if cx.spec.system_databases.contains(&database) {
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
    let Some((changes, warnings)) = changes(cx, cur.rest()) else {
        return Handled::No;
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
                    Some(d) if !d.eq_ignore_ascii_case("current_timestamp") => Some(d.clone()),
                    Some(_) => return Handled::Miss,
                    None if c.nullable => None,
                    None => match implicit_value(&c) {
                        Some(v) => Some(v),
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
    let notes: Vec<Note> = std::iter::repeat_n((), warnings.min(super::state::MAX_NOTES))
        .filter_map(|()| cx.note(NoteLevel::Warning, "display_width", &[]))
        .collect();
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
