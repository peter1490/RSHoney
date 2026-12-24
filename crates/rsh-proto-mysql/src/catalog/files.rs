//! `INTO OUTFILE`/`DUMPFILE`, `LOAD_FILE()` and `LOAD DATA INFILE`. Files live in the
//! session only: nothing is read from or written to the host. Paths are resolved lexically
//! against the one directory the persona allows.

use super::state::{MAX_BYTES, MAX_FILES, SessionFile};
use super::value::{self, Literal};
use super::{Cursor, Cx, Handled, View, ok, store};
use crate::responder::{Cell, ColumnSpec, StatementResult};
use crate::sqltok::{Token, TokenKind};

/// Resolves `.` and `..` of an absolute path; `None` for a relative one.
fn resolve(path: &str) -> Option<Vec<&str>> {
    let rest = path.strip_prefix('/')?;
    let mut out = Vec::new();
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            p => out.push(p),
        }
    }
    Some(out)
}

/// Where a path stands against the allowed directory.
enum Place {
    /// A file name directly in it.
    Inside(String),
    /// The directory itself.
    Directory,
    /// Anywhere else.
    Outside,
}

fn place(cx: &Cx<'_>, path: &str) -> Option<Place> {
    let files = cx.spec.files.as_ref()?;
    let allowed = cx.req.session.variable(&files.directory_variable)?;
    if allowed.eq_ignore_ascii_case("null") || allowed.is_empty() || path.len() > 4096 {
        return Some(Place::Outside);
    }
    let allowed = resolve(allowed)?;
    let Some(parts) = resolve(path) else {
        return Some(Place::Outside);
    };
    if parts == allowed {
        return Some(Place::Directory);
    }
    // The reference's directory has no subdirectory.
    let inside = parts.len() == allowed.len().saturating_add(1) && parts.starts_with(&allowed);
    Some(if inside {
        Place::Inside(format!("/{}", parts.join("/")))
    } else {
        Place::Outside
    })
}

fn content<'a>(cx: &Cx<'a>, resolved: &str) -> Option<&'a [u8]> {
    cx.req
        .session
        .catalog
        .files
        .iter()
        .find(|f| f.path == resolved)
        .map(|f| f.content.as_slice())
}

/// The clauses of `FIELDS`/`LINES`.
struct Format {
    field_end: Vec<u8>,
    enclosed: Vec<u8>,
    escaped: Vec<u8>,
    line_start: Vec<u8>,
    line_end: Vec<u8>,
}

impl Default for Format {
    fn default() -> Self {
        Self {
            field_end: b"\t".to_vec(),
            enclosed: Vec::new(),
            escaped: b"\\".to_vec(),
            line_start: Vec::new(),
            line_end: b"\n".to_vec(),
        }
    }
}

impl Format {
    fn write(&self, value: &Cell, out: &mut Vec<u8>) {
        let escape = self.escaped.first().copied();
        let Cell::Value(v) = value else {
            match escape {
                Some(e) => out.extend([e, b'N']),
                None => out.extend(b"NULL"),
            }
            return;
        };
        out.extend(&self.enclosed);
        for &b in v {
            let special = Some(b) == escape
                || Some(b) == self.enclosed.first().copied()
                || (self.enclosed.is_empty()
                    && (Some(b) == self.field_end.first().copied()
                        || Some(b) == self.line_end.first().copied()));
            match escape {
                Some(e) if b == 0 => out.extend([e, b'0']),
                Some(e) if special => out.extend([e, b]),
                _ => out.push(b),
            }
        }
        out.extend(&self.enclosed);
    }
}

fn string(cur: &mut Cursor<'_>) -> Option<Vec<u8>> {
    let t = cur.advance()?;
    let bytes = match t.kind {
        TokenKind::String => t.value.clone().into_bytes(),
        TokenKind::Hex => crate::sqltok::decode_hex(&t.value)?,
        _ => return None,
    };
    (bytes.len() <= 16).then_some(bytes)
}

fn format(cur: &mut Cursor<'_>) -> Option<Format> {
    let mut f = Format::default();
    if cur.any(&["fields", "columns"]) {
        loop {
            if cur.words(&["terminated", "by"]) {
                f.field_end = string(cur)?;
            } else if cur.words(&["optionally", "enclosed", "by"]) {
                // Only strings would be enclosed; the types are not at hand.
                return None;
            } else if cur.words(&["enclosed", "by"]) {
                f.enclosed = string(cur)?;
            } else if cur.words(&["escaped", "by"]) {
                f.escaped = string(cur)?;
            } else {
                break;
            }
        }
    }
    if cur.word("lines") {
        loop {
            if cur.words(&["starting", "by"]) {
                f.line_start = string(cur)?;
            } else if cur.words(&["terminated", "by"]) {
                f.line_end = string(cur)?;
            } else {
                break;
            }
        }
    }
    Some(f)
}

/// `SELECT`: writing a file, or reading one with `LOAD_FILE()`.
pub(crate) fn select(cx: &Cx<'_>) -> Handled {
    if cx.spec.files.is_none() {
        return Handled::No;
    }
    let into = super::at_depth0(cx.toks, |t| t.is_word("into"));
    let writes = into.filter(|&i| {
        cx.toks
            .get(i.saturating_add(1))
            .is_some_and(|t| t.is_word("outfile") || t.is_word("dumpfile"))
    });
    match writes {
        Some(at) => into_file(cx, at),
        None => load_file(cx),
    }
}

fn into_file(cx: &Cx<'_>, at: usize) -> Handled {
    let mut cur = cx.cursor();
    cur.at = at.saturating_add(1);
    let dump = cur.word("dumpfile");
    if !dump && !cur.word("outfile") {
        return Handled::No;
    }
    let Some(path) = cur.advance().filter(|t| t.kind == TokenKind::String) else {
        return Handled::No;
    };
    let path = path.value.clone();
    if cur.words(&["character", "set"]) && cur.advance().is_none() {
        return Handled::No;
    }
    let format = if dump {
        Format::default()
    } else {
        match format(&mut cur) {
            Some(f) => f,
            None => return Handled::Miss,
        }
    };
    if cx.access().is_none() {
        return Handled::No;
    }
    if !cx.global() {
        return cx.fail("file_denied", &[]);
    }
    // The statement without the clause.
    let mut select: Vec<Token> = cx.toks.get(..at).unwrap_or_default().to_vec();
    select.extend_from_slice(cur.rest());
    let Some(result) = cx.recorded.select(cx.req, &select) else {
        return Handled::Miss;
    };
    if result.error.is_some() {
        return Handled::one(result);
    }
    let resolved = match place(cx, &path) {
        Some(Place::Inside(p)) => p,
        Some(Place::Directory) => return cx.fail("file_exists", &[("path", &path)]),
        Some(Place::Outside) => return cx.fail("secure_file_priv", &[]),
        None => return Handled::Miss,
    };
    if content(cx, &resolved).is_some() {
        return cx.fail("file_exists", &[("path", &path)]);
    }
    if dump && result.rows.len() > 1 {
        return cx.fail("too_many_rows", &[]);
    }
    let mut out = Vec::new();
    for row in &result.rows {
        if dump {
            for cell in row {
                if let Cell::Value(v) = cell {
                    out.extend(v);
                }
            }
        } else {
            out.extend(&format.line_start);
            for (i, cell) in row.iter().enumerate() {
                if i > 0 {
                    out.extend(&format.field_end);
                }
                format.write(cell, &mut out);
            }
            out.extend(&format.line_end);
        }
        if out.len() > MAX_BYTES {
            return Handled::Miss;
        }
    }
    let mut catalog = cx.req.session.catalog.clone();
    if catalog.files.len() >= MAX_FILES {
        return Handled::Miss;
    }
    catalog.files.push(SessionFile {
        path: resolved,
        content: out,
    });
    let Some(stored) = store(catalog) else {
        return Handled::Miss;
    };
    let rows = u64::try_from(result.rows.len()).unwrap_or(u64::MAX);
    let mut r = ok("write:file", rows, Vec::new());
    r.status_add |= result.status_add;
    r.effects.push(stored);
    Handled::one(r)
}

/// Whether the expression is `LOAD_FILE(path)`, `HEX(…)` or `LENGTH(…)` of it: its wrapper
/// and path.
fn file_call<'a>(cur: &mut Cursor<'a>) -> Option<(Option<&'static str>, String)> {
    let wrapper = if cur.peek()?.is_word("hex") {
        Some("hex")
    } else if cur.peek()?.is_word("length") {
        Some("length")
    } else {
        None
    };
    let mut inner = if wrapper.is_some() {
        cur.advance();
        let group = cur.group()?;
        cur.over(group)
    } else {
        *cur
    };
    if !inner.word("load_file") {
        return None;
    }
    let argument = inner.group()?;
    let mut a = inner.over(argument);
    let path = match value::literal(&mut a)? {
        Literal::Text(t) => t,
        Literal::Null => String::new(),
        _ => return None,
    };
    if !a.done() {
        return None;
    }
    match wrapper {
        Some(_) if !inner.done() => return None,
        Some(_) => {}
        None => *cur = inner,
    }
    Some((wrapper, path))
}

/// `SELECT LOAD_FILE(…)`, alone or among other expressions without a table.
fn load_file(cx: &Cx<'_>) -> Handled {
    let Some(files) = cx.spec.files.as_ref() else {
        return Handled::No;
    };
    let mut cur = cx.cursor();
    if !cur.word("select") || !cx.toks.iter().any(|t| t.is_word("load_file")) {
        return Handled::No;
    }
    let body = cur.rest();
    if super::at_depth0(body, |t| t.is_word("from") || t.is_word("where")).is_some() {
        return Handled::No;
    }
    let mut columns: Vec<crate::codec::ColumnDef> = Vec::new();
    let mut row = Vec::new();
    for item in super::list(body) {
        // `expr [[AS] alias]`
        let (expr, alias) = match item {
            [head @ .., a, b] if a.is_word("as") => (head, Some(b)),
            [head @ .., b]
                if head.last().is_some_and(|t| t.is_punct(")"))
                    && matches!(b.kind, TokenKind::Word | TokenKind::QuotedIdent) =>
            {
                (head, Some(b))
            }
            _ => (item, None),
        };
        let raw = match (expr.first(), expr.last()) {
            (Some(a), Some(b)) => cx.req.statement.raw.get(a.span.start..b.span.end),
            _ => None,
        };
        let Some(raw) = raw else {
            return Handled::No;
        };
        let name = match alias {
            Some(t) if t.kind == TokenKind::Word => {
                cx.req.statement.raw.get(t.span.clone()).unwrap_or(raw)
            }
            Some(t) => &t.value,
            None => raw,
        };
        let mut c = cur.over(expr);
        let (spec, cell): (&ColumnSpec, Cell) = match file_call(&mut c) {
            Some((wrapper, path)) if c.done() => {
                let found = match place(cx, &path) {
                    Some(Place::Inside(p)) if cx.global() => content(cx, &p),
                    _ => None,
                };
                match wrapper {
                    Some("hex") => (
                        &files.hex,
                        found.map_or(Cell::Null, |b| Cell::Value(hex_upper(b))),
                    ),
                    Some(_) => (
                        &files.length,
                        found.map_or(Cell::Null, |b| Cell::Value(b.len().to_string().into())),
                    ),
                    None => (
                        &files.load_file,
                        found.map_or(Cell::Null, |b| Cell::Value(b.to_vec())),
                    ),
                }
            }
            _ => {
                // Another expression of the list: the recorded evaluator's.
                let mut select: Vec<Token> = cx.toks.first().cloned().into_iter().collect();
                select.extend_from_slice(item);
                let Some(r) = cx.recorded.select(cx.req, &select) else {
                    return Handled::Miss;
                };
                let (Some(cols), Some(cells)) = (r.columns, r.rows.into_iter().next()) else {
                    return Handled::Miss;
                };
                columns.extend(cols);
                row.extend(cells);
                continue;
            }
        };
        columns.push(crate::responder::column_def(
            spec,
            &crate::responder::Subst {
                req: cx.req,
                captures: &[],
                rows: 0,
            },
            Some(name),
        ));
        row.push(cell);
    }
    Handled::one(StatementResult::with_rows(
        "catalog:load_file",
        columns,
        vec![row],
    ))
}

fn hex_upper(bytes: &[u8]) -> Vec<u8> {
    hex::encode_upper(bytes).into_bytes()
}

/// `LOAD DATA INFILE`. `LOCAL` never reaches the responder.
pub(crate) fn load_data(cx: &Cx<'_>) -> Handled {
    if cx.spec.files.is_none() {
        return Handled::No;
    }
    let mut cur = cx.cursor();
    if !cur.words(&["load", "data"]) && !cur.words(&["load", "xml"]) {
        return Handled::No;
    }
    cur.any(&["low_priority", "concurrent"]);
    if !cur.word("infile") {
        return Handled::No;
    }
    let Some(path) = cur.advance().filter(|t| t.kind == TokenKind::String) else {
        return Handled::No;
    };
    let path = path.value.clone();
    if cx.access().is_none() {
        return Handled::No;
    }
    if !cx.global() {
        return cx.fail("global_access_denied", &[("user", &cx.req.session.user)]);
    }
    cur.any(&["replace", "ignore"]);
    if !cur.words(&["into", "table"]) {
        return Handled::No;
    }
    let Some((database, name)) = cur.qualified() else {
        return Handled::No;
    };
    let Some(database) = database.or_else(|| cx.req.session.database.clone()) else {
        return cx.no_database();
    };
    if !cx.database_exists(&database)
        || matches!(cx.view(&database, &name), View::Missing | View::NoDatabase)
    {
        return cx.fail("no_such_table", &[("db", &database), ("table", &name)]);
    }
    match place(cx, &path) {
        Some(Place::Outside) => cx.fail("secure_file_priv", &[]),
        Some(Place::Inside(p)) => {
            if content(cx, &p).is_some() {
                // Reading it back into a table is not worked out.
                Handled::Miss
            } else {
                cx.fail("file_not_found", &[("path", &path)])
            }
        }
        _ => Handled::Miss,
    }
}
