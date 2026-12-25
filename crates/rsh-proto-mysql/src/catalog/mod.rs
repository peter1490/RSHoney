//! Writes and administration over the recorded tables, as one session sees them
//! (`rsh-mysql-exchanges/1`: `catalog`).
//!
//! Nothing is executed. A statement of the small grammar here is checked against the rules
//! recorded of the reference (names, columns, types, keys, foreign keys, privileges), answered
//! with the descriptor's texts, and its effect is kept in the session ([`Catalog`]), so that
//! the next statement sees it. A statement outside the grammar is not handled: it goes to the
//! recorded exchanges and, failing those, to the persona's miss answer. The reference has more
//! rules than were recorded: the crate's README lists the known differences.

mod accounts;
mod ddl;
mod define;
mod dml;
pub(crate) mod expr;
mod files;
mod savepoint;
mod show;
mod spec;
mod state;
mod value;

pub use spec::{
    Access, CatalogSpec, ColumnType, Diagnostics, Files, ForeignKey, GrantAccount, Grants, Info,
    Maintenance, ShowCreate, ShowDatabases, ShowTables,
};
pub use state::{
    Catalog, Counter, Grant, Note, NoteLevel, Savepoint, ScopedGrant, SessionColumn, SessionFile,
    SessionTable, SessionUser, TableData, TableState,
};

pub(crate) use show::listing_rows;
pub(crate) use state::{MAX_BYTES, MAX_NOTES, MAX_VALUE};
pub(crate) use value::{Literal, column_spec, now_at, parse_datetime, user_variable};

use crate::responder::{Cell, Effect, QueryPath, QueryRequest, StatementResult, ValueSpec};
use crate::sqltok::{Token, TokenKind};
use crate::tables::{Recorded, TableSpec, error_out, rows_of};

/// What this module made of a statement.
pub(crate) enum Handled {
    /// Not a statement of its grammar.
    No,
    /// Its business, but it cannot tell the answer: nothing else may answer it either.
    Miss,
    /// The answer.
    Results(Vec<StatementResult>),
}

impl Handled {
    pub(crate) fn one(r: StatementResult) -> Self {
        Handled::Results(vec![r])
    }
}

/// How a table of a statement stands for this session.
pub(crate) enum View<'a> {
    /// A table of the reference the session has not touched.
    Recorded,
    /// One the session created or changed.
    Session(&'a SessionTable),
    /// No such table.
    Missing,
    /// No such database.
    NoDatabase,
}

/// What a statement is looked at with.
pub(crate) struct Cx<'a> {
    pub(crate) spec: &'a CatalogSpec,
    pub(crate) recorded: &'a Recorded<'a>,
    pub(crate) req: &'a QueryRequest<'a>,
    /// The statement's tokens, without a closing `;`.
    pub(crate) toks: &'a [Token],
}

/// Answers a write or administration statement, or a listing the session changed.
pub(crate) fn answer(cx: &Cx<'_>) -> Handled {
    // Preparing a statement changes nothing.
    if cx.req.path == QueryPath::Prepare {
        return Handled::No;
    }
    let Some(first) = cx.toks.first() else {
        return Handled::No;
    };
    if first.kind != TokenKind::Word {
        return Handled::No;
    }
    match first.value.as_str() {
        "insert" | "replace" => dml::insert(cx),
        "update" => dml::update(cx),
        "delete" => dml::delete(cx),
        "truncate" => dml::truncate(cx),
        "create" => match cx.toks.get(1).map(|t| t.value.as_str()) {
            Some("user") => accounts::create_user(cx),
            _ => ddl::create(cx),
        },
        "drop" => match cx.toks.get(1).map(|t| t.value.as_str()) {
            Some("user") => accounts::drop_user(cx),
            _ => ddl::drop(cx),
        },
        "alter" => match cx.toks.get(1).map(|t| t.value.as_str()) {
            Some("user") => accounts::alter_user(cx),
            _ => ddl::alter(cx),
        },
        "rename" => accounts::rename_user(cx),
        "grant" => accounts::grant(cx),
        "revoke" => accounts::revoke(cx),
        "set" => accounts::set_password(cx),
        "load" => files::load_data(cx),
        "select" => files::select(cx),
        "show" => match show::show(cx) {
            Handled::No => accounts::show(cx),
            h => h,
        },
        "describe" | "desc" | "explain" => show::describe(cx),
        "optimize" | "check" | "analyze" | "repair" => show::maintenance(cx),
        "savepoint" => savepoint::savepoint(cx),
        "rollback" => savepoint::rollback_to(cx),
        "release" => savepoint::release(cx),
        _ => Handled::No,
    }
}

impl<'a> Cx<'a> {
    /// What a constant expression of the statement is computed against.
    pub(crate) fn env(&self) -> expr::Env<'a> {
        expr::Env {
            spec: Some(self.spec),
            recorded: self.recorded,
            req: self.req,
        }
    }

    pub(crate) fn cursor(&self) -> Cursor<'a> {
        Cursor {
            req: self.req,
            toks: self.toks,
            at: 0,
        }
    }

    /// What the login user may change.
    pub(crate) fn access(&self) -> Option<&'a Access> {
        self.spec.accounts.get(&self.req.session.user)
    }

    pub(crate) fn global(&self) -> bool {
        self.access().is_some_and(|a| a.global)
    }

    pub(crate) fn may_write(&self, database: &str) -> bool {
        self.access()
            .is_some_and(|a| a.global || a.databases.iter().any(|d| d == database))
    }

    pub(crate) fn is_ignore_case(&self, database: &str) -> bool {
        self.spec
            .ignore_case_databases
            .iter()
            .any(|d| d.eq_ignore_ascii_case(database))
    }

    /// The database as the server names it.
    pub(crate) fn canonical(&self, database: &str) -> String {
        self.spec
            .ignore_case_databases
            .iter()
            .find(|d| d.eq_ignore_ascii_case(database))
            .cloned()
            .unwrap_or_else(|| database.to_owned())
    }

    pub(crate) fn database_exists(&self, database: &str) -> bool {
        database_exists(self.spec, self.req, database)
    }

    /// The table as the session sees it.
    pub(crate) fn view(&self, database: &str, name: &str) -> View<'a> {
        if !self.database_exists(database) {
            return View::NoDatabase;
        }
        if let Some(t) = self.req.session.catalog.table(database, name) {
            return match t.state {
                TableState::Dropped => View::Missing,
                _ => View::Session(t),
            };
        }
        let fresh = self
            .req
            .session
            .created_databases
            .iter()
            .any(|d| d == database);
        if !fresh && self.recorded_names(database).iter().any(|n| n == name) {
            return View::Recorded;
        }
        View::Missing
    }

    /// Names of the reference's tables of a database, as this user sees them.
    pub(crate) fn recorded_names(&self, database: &str) -> Vec<String> {
        let id = format!("tables.{database}");
        if let Some(t) = self.recorded.table_by_id(&id, self.req) {
            return rows_of(t, self.req, self.recorded.max_rows)
                .into_iter()
                .filter_map(|r| match r.into_iter().next() {
                    Some(Cell::Value(v)) => String::from_utf8(v).ok(),
                    _ => None,
                })
                .collect();
        }
        self.recorded
            .tables
            .iter()
            .filter(|t| t.schema == database && crate::responder::when_holds(&t.when, self.req))
            .map(|t| t.name.clone())
            .collect()
    }

    /// A system database holds this table, whoever may see it: any account's listing tells.
    pub(crate) fn system_table_exists(&self, database: &str, name: &str) -> bool {
        let id = format!("tables.{database}");
        self.recorded
            .tables
            .iter()
            .filter(|t| t.id == id)
            .flat_map(|t| rows_of(t, self.req, self.recorded.max_rows))
            .any(|r| matches!(r.first(), Some(Cell::Value(v)) if v.as_slice() == name.as_bytes()))
    }

    /// Names of the tables a database holds for this session, sorted.
    pub(crate) fn table_names(&self, database: &str) -> Vec<String> {
        let session = &self.req.session;
        let mut names: Vec<String> = if session.created_databases.iter().any(|d| d == database) {
            Vec::new()
        } else {
            self.recorded_names(database)
        };
        for t in &session.catalog.tables {
            if t.database != database {
                continue;
            }
            names.retain(|n| n != &t.name);
            if t.state != TableState::Dropped {
                names.push(t.name.clone());
            }
        }
        names.sort();
        names
    }

    /// The rows and columns of a table the session is about to change.
    pub(crate) fn data(&self, database: &str, name: &str) -> Option<TableData> {
        match self.view(database, name) {
            View::Session(t) => match &t.state {
                TableState::Data(d) => Some(d.clone()),
                _ => None,
            },
            View::Recorded => self.recorded_data(database, name),
            _ => None,
        }
    }

    fn recorded_data(&self, database: &str, name: &str) -> Option<TableData> {
        let spec = self.recorded_spec(database, name)?;
        let columns = self.recorded_columns(database, name)?;
        if columns.len() != spec.columns.len() {
            return None;
        }
        let rows: Vec<Vec<Option<Vec<u8>>>> = rows_of(spec, self.req, self.recorded.max_rows)
            .into_iter()
            .map(|r| {
                r.into_iter()
                    .map(|c| match c {
                        Cell::Null => None,
                        Cell::Value(v) => Some(v),
                    })
                    .collect()
            })
            .collect();
        let mut next_auto = self.req.session.catalog.counter(database, name);
        if let Some(i) = columns.iter().position(|c| c.auto_increment) {
            for r in &rows {
                if let Some(Some(v)) = r.get(i)
                    && let Ok(v) = std::str::from_utf8(v).unwrap_or_default().parse::<u64>()
                {
                    next_auto = next_auto.max(v.saturating_add(1));
                }
            }
        }
        Some(TableData {
            columns,
            rows,
            next_auto,
            renderable: false,
        })
    }

    /// The recorded table of a name that this user may read.
    pub(crate) fn recorded_spec(&self, database: &str, name: &str) -> Option<&'a TableSpec> {
        self.recorded.tables.iter().find(|t| {
            t.schema == database
                && t.name == name
                && crate::responder::when_holds(&t.when, self.req)
        })
    }

    /// Column facts of a recorded table, from the `SHOW COLUMNS` the reference answered.
    pub(crate) fn recorded_columns(
        &self,
        database: &str,
        name: &str,
    ) -> Option<Vec<SessionColumn>> {
        let id = format!("columns.{database}.{name}");
        let t = self.recorded.table_by_id(&id, self.req)?;
        let text = |v: Option<&Option<ValueSpec>>| match v {
            Some(Some(ValueSpec::Text(s))) => Some(s.clone()),
            _ => None,
        };
        t.rows
            .iter()
            .map(|r| {
                let key = text(r.get(3)).unwrap_or_default();
                Some(SessionColumn {
                    name: text(r.first())?,
                    ty: text(r.get(1))?,
                    nullable: text(r.get(2)).as_deref() == Some("YES"),
                    primary: key == "PRI",
                    unique: key == "UNI",
                    multiple: key == "MUL",
                    default: text(r.get(4)),
                    auto_increment: text(r.get(5))
                        .unwrap_or_default()
                        .contains("auto_increment"),
                })
            })
            .collect()
    }

    /// Whether a word is reserved and so no identifier without quotes.
    pub(crate) fn is_reserved(&self, word: &str) -> bool {
        self.spec
            .reserved_words
            .iter()
            .any(|w| w.eq_ignore_ascii_case(word))
    }

    /// The syntax error the server gives at this token.
    pub(crate) fn syntax_at(&self, t: &Token) -> Handled {
        self.recorded
            .syntax_error(self.req, Some(t))
            .map_or(Handled::Miss, Handled::one)
    }

    /// An error of the descriptor, with these values.
    pub(crate) fn error(&self, key: &str, vars: &[(&str, &str)]) -> StatementResult {
        error_result(self.spec, self.req, key, vars)
    }

    /// The error as a handled answer.
    pub(crate) fn fail(&self, key: &str, vars: &[(&str, &str)]) -> Handled {
        Handled::one(self.error(key, vars))
    }

    /// `Access denied … to database`.
    pub(crate) fn deny_database(&self, database: &str) -> Handled {
        let user = self.req.session.user.clone();
        self.fail("database_denied", &[("user", &user), ("db", database)])
    }

    /// `<command> command denied …`.
    pub(crate) fn deny_table(&self, command: &str, table: &str) -> Handled {
        let user = self.req.session.user.clone();
        let ip = self.req.conn.peer.ip().to_string();
        self.fail(
            "table_denied",
            &[
                ("command", command),
                ("user", &user),
                ("ip", &ip),
                ("table", table),
            ],
        )
    }

    /// A note or warning of the diagnostics area, from an error key.
    pub(crate) fn note(&self, level: NoteLevel, key: &str, vars: &[(&str, &str)]) -> Option<Note> {
        note_of(self.spec, self.req, level, key, vars)
    }

    /// `No database selected`.
    pub(crate) fn no_database(&self) -> Handled {
        let mut r = StatementResult::named("catalog:no_database");
        r.error = Some(crate::responder::ErrorOut::Persona {
            key: "no_database".into(),
            vars: Vec::new(),
        });
        Handled::one(r)
    }
}

/// Whether the statement reads something this session changed, so that a recorded exchange
/// would show it as it was before.
pub(crate) fn reads_changed(req: &QueryRequest<'_>, toks: &[Token]) -> bool {
    let s = req.session;
    if s.catalog.is_empty() && s.created_databases.is_empty() && s.dropped_databases.is_empty() {
        return false;
    }
    let reads = toks.first().is_some_and(|t| {
        ["select", "show", "describe", "desc", "explain", "table"]
            .iter()
            .any(|w| t.is_word(w))
    });
    if !reads {
        return false;
    }
    let named = |t: &Token, name: &str| {
        matches!(
            t.kind,
            TokenKind::Word | TokenKind::QuotedIdent | TokenKind::String
        ) && t.value.eq_ignore_ascii_case(name)
    };
    let schema_changed = !s.catalog.tables.is_empty()
        || !s.created_databases.is_empty()
        || !s.dropped_databases.is_empty();
    toks.iter().any(|t| {
        s.catalog
            .tables
            .iter()
            .any(|c| named(t, &c.name) || named(t, &c.database))
            || s.created_databases
                .iter()
                .chain(&s.dropped_databases)
                .any(|d| named(t, d))
            || (!s.catalog.users.is_empty() && (named(t, "user") || named(t, "grants")))
            || (schema_changed
                && ["information_schema", "databases", "schemas", "tables"]
                    .iter()
                    .any(|w| named(t, w)))
    })
}

pub(crate) fn database_exists(spec: &CatalogSpec, req: &QueryRequest<'_>, database: &str) -> bool {
    let session = req.session;
    session.created_databases.iter().any(|d| d == database)
        || (spec.databases.iter().any(|d| d == database)
            && !session.dropped_databases.iter().any(|d| d == database))
}

pub(crate) fn error_result(
    spec: &CatalogSpec,
    req: &QueryRequest<'_>,
    key: &str,
    vars: &[(&str, &str)],
) -> StatementResult {
    let mut r = StatementResult::named(&format!("catalog:{key}"));
    r.error = spec.errors.get(key).map(|e| error_out(req, e, vars));
    if r.error.is_none() {
        // Unreachable for the keys of `REQUIRED_ERRORS`, which `compile` checks.
        r.error = Some(crate::responder::ErrorOut::Persona {
            key: "syntax".into(),
            vars: Vec::new(),
        });
    }
    r
}

pub(crate) fn note_of(
    spec: &CatalogSpec,
    req: &QueryRequest<'_>,
    level: NoteLevel,
    key: &str,
    vars: &[(&str, &str)],
) -> Option<Note> {
    match error_out(req, spec.errors.get(key)?, vars) {
        crate::responder::ErrorOut::Fields { code, message, .. } => Some(Note {
            level,
            code,
            message,
        }),
        crate::responder::ErrorOut::Persona { .. } => None,
    }
}

/// An `OK` of a data or definition statement.
pub(crate) fn ok(source: &str, affected: u64, notes: Vec<Note>) -> StatementResult {
    let mut r = StatementResult::named(source);
    r.ok.affected_rows = affected;
    r.warnings = u16::try_from(notes.len()).unwrap_or(u16::MAX);
    if !notes.is_empty() {
        r.effects.push(Effect::Notes(notes));
    }
    r
}

/// The effect that stores what the session changed; `None` when it would not fit.
pub(crate) fn store(catalog: Catalog) -> Option<Effect> {
    catalog.fits().then(|| Effect::Catalog(Box::new(catalog)))
}

/// A position in the statement.
#[derive(Clone, Copy)]
pub(crate) struct Cursor<'a> {
    pub(crate) req: &'a QueryRequest<'a>,
    pub(crate) toks: &'a [Token],
    pub(crate) at: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn peek(&self) -> Option<&'a Token> {
        self.toks.get(self.at)
    }

    pub(crate) fn peek_at(&self, n: usize) -> Option<&'a Token> {
        self.toks.get(self.at.saturating_add(n))
    }

    pub(crate) fn advance(&mut self) -> Option<&'a Token> {
        let t = self.toks.get(self.at)?;
        self.at = self.at.saturating_add(1);
        Some(t)
    }

    pub(crate) fn done(&self) -> bool {
        self.at >= self.toks.len()
    }

    pub(crate) fn rest(&self) -> &'a [Token] {
        self.toks.get(self.at..).unwrap_or_default()
    }

    /// Takes the word `w`.
    pub(crate) fn word(&mut self, w: &str) -> bool {
        let found = self.peek().is_some_and(|t| t.is_word(w));
        if found {
            self.at = self.at.saturating_add(1);
        }
        found
    }

    /// Takes all the words, or none.
    pub(crate) fn words(&mut self, ws: &[&str]) -> bool {
        let found = ws
            .iter()
            .enumerate()
            .all(|(i, w)| self.peek_at(i).is_some_and(|t| t.is_word(w)));
        if found {
            self.at = self.at.saturating_add(ws.len());
        }
        found
    }

    /// Takes any one of the words.
    pub(crate) fn any(&mut self, ws: &[&str]) -> bool {
        ws.iter().any(|w| self.word(w))
    }

    pub(crate) fn punct(&mut self, p: &str) -> bool {
        let found = self.peek().is_some_and(|t| t.is_punct(p));
        if found {
            self.at = self.at.saturating_add(1);
        }
        found
    }

    /// An identifier as written.
    pub(crate) fn ident(&mut self) -> Option<String> {
        let t = self.peek()?;
        let name = match t.kind {
            TokenKind::Word => self
                .req
                .statement
                .raw
                .get(t.span.clone())
                .map(str::to_owned)?,
            TokenKind::QuotedIdent => t.value.clone(),
            _ => return None,
        };
        if name.is_empty() || name.chars().count() > 64 {
            return None;
        }
        self.at = self.at.saturating_add(1);
        Some(name)
    }

    /// `[db.]name`.
    pub(crate) fn qualified(&mut self) -> Option<(Option<String>, String)> {
        let first = self.ident()?;
        if self.punct(".") {
            let name = self.ident()?;
            return Some((Some(first), name));
        }
        Some((None, first))
    }

    /// The tokens inside a parenthesis, which is taken.
    pub(crate) fn group(&mut self) -> Option<&'a [Token]> {
        if !self.peek()?.is_punct("(") {
            return None;
        }
        let start = self.at.saturating_add(1);
        let mut depth = 0usize;
        for (i, t) in self.toks.iter().enumerate().skip(self.at) {
            if t.is_punct("(") {
                depth = depth.saturating_add(1);
            } else if t.is_punct(")") {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    self.at = i.saturating_add(1);
                    return self.toks.get(start..i);
                }
            }
        }
        None
    }

    /// A cursor over other tokens of the same statement.
    pub(crate) fn over(&self, toks: &'a [Token]) -> Cursor<'a> {
        Cursor {
            req: self.req,
            toks,
            at: 0,
        }
    }
}

/// Splits at commas outside parentheses.
pub(crate) fn list(toks: &[Token]) -> Vec<&[Token]> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, t) in toks.iter().enumerate() {
        if t.is_punct("(") {
            depth = depth.saturating_add(1);
        } else if t.is_punct(")") {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && t.is_punct(",") {
            out.push(toks.get(start..i).unwrap_or_default());
            start = i.saturating_add(1);
        }
    }
    out.push(toks.get(start..).unwrap_or_default());
    out
}

/// Position of the first token outside parentheses that `is` accepts.
pub(crate) fn at_depth0(toks: &[Token], is: impl Fn(&Token) -> bool) -> Option<usize> {
    let mut depth = 0usize;
    for (i, t) in toks.iter().enumerate() {
        if t.is_punct("(") {
            depth = depth.saturating_add(1);
        } else if t.is_punct(")") {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && is(t) {
            return Some(i);
        }
    }
    None
}
