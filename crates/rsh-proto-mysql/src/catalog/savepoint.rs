//! `SAVEPOINT`, `ROLLBACK TO` and `RELEASE SAVEPOINT` over the session's tables.

use super::state::{MAX_SAVEPOINTS, Savepoint};
use super::{Cursor, Cx, Handled, ok, store};
use crate::responder::Effect;
use crate::sqltok::TokenKind;

/// A savepoint name: an identifier; anything else is a syntax error at that token.
fn name(cx: &Cx<'_>, cur: &mut Cursor<'_>) -> Result<String, Box<Handled>> {
    let Some(t) = cur.peek() else {
        return Err(Box::new(Handled::No));
    };
    let identifier = match t.kind {
        TokenKind::QuotedIdent => true,
        TokenKind::Word => !cx.is_reserved(&t.value),
        _ => false,
    };
    if !identifier {
        return Err(Box::new(cx.syntax_at(t)));
    }
    cur.ident().ok_or_else(|| Box::new(Handled::No))
}

/// A name written after all that can be, or the statement is not one of these.
fn last_name(cx: &Cx<'_>, cur: &mut Cursor<'_>) -> Result<String, Box<Handled>> {
    let name = name(cx, cur)?;
    if !cur.done() {
        return Err(Box::new(Handled::No));
    }
    Ok(name)
}

/// The position of a savepoint; names are compared without case.
fn find(cx: &Cx<'_>, name: &str) -> Option<usize> {
    cx.req
        .session
        .catalog
        .savepoints
        .iter()
        .rposition(|s| s.name.eq_ignore_ascii_case(name))
}

fn saved(cx: &Cx<'_>, catalog: super::state::Catalog, effects: Vec<Effect>) -> Handled {
    let _ = cx;
    let Some(stored) = store(catalog) else {
        return Handled::Miss;
    };
    let mut r = ok("write:savepoint", 0, Vec::new());
    r.effects.extend(effects);
    r.effects.push(stored);
    Handled::one(r)
}

pub(crate) fn savepoint(cx: &Cx<'_>) -> Handled {
    let mut cur = cx.cursor();
    if !cur.word("savepoint") {
        return Handled::No;
    }
    let name = match last_name(cx, &mut cur) {
        Ok(n) => n,
        Err(h) => return *h,
    };
    let session = cx.req.session;
    // Outside a transaction the statement succeeds and keeps nothing.
    if session.autocommit && !session.in_transaction {
        return Handled::one(ok("write:savepoint", 0, Vec::new()));
    }
    let mut catalog = session.catalog.clone();
    catalog
        .savepoints
        .retain(|s| !s.name.eq_ignore_ascii_case(&name));
    if catalog.savepoints.len() >= MAX_SAVEPOINTS {
        return Handled::Miss;
    }
    catalog.savepoints.push(Savepoint {
        name,
        tables: catalog.tables.clone(),
    });
    saved(cx, catalog, Vec::new())
}

/// `ROLLBACK [WORK] TO [SAVEPOINT] name`; any other `ROLLBACK` is the session's.
pub(crate) fn rollback_to(cx: &Cx<'_>) -> Handled {
    let mut cur = cx.cursor();
    if !cur.word("rollback") {
        return Handled::No;
    }
    cur.word("work");
    if !cur.word("to") {
        return Handled::No;
    }
    cur.word("savepoint");
    let name = match last_name(cx, &mut cur) {
        Ok(n) => n,
        Err(h) => return *h,
    };
    let Some(i) = find(cx, &name) else {
        return cx.fail("savepoint_missing", &[("name", &name)]);
    };
    let mut catalog = cx.req.session.catalog.clone();
    let Some(tables) = catalog.savepoints.get(i).map(|s| s.tables.clone()) else {
        return Handled::Miss;
    };
    catalog.savepoints.truncate(i.saturating_add(1));
    catalog.restore(tables);
    saved(cx, catalog, Vec::new())
}

pub(crate) fn release(cx: &Cx<'_>) -> Handled {
    let mut cur = cx.cursor();
    if !cur.words(&["release", "savepoint"]) {
        return Handled::No;
    }
    let name = match last_name(cx, &mut cur) {
        Ok(n) => n,
        Err(h) => return *h,
    };
    let Some(i) = find(cx, &name) else {
        return cx.fail("savepoint_missing", &[("name", &name)]);
    };
    let mut catalog = cx.req.session.catalog.clone();
    catalog.savepoints.truncate(i);
    saved(cx, catalog, Vec::new())
}
