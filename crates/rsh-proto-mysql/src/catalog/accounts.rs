//! Accounts and privileges: `CREATE`/`ALTER`/`RENAME`/`DROP USER`, `SET PASSWORD`, `GRANT`,
//! `REVOKE` and `SHOW GRANTS`. Passwords are not kept: the capture of the credential is the
//! service's business.

use super::state::{Catalog, Grant, MAX_NOTES, Note, NoteLevel, ScopedGrant, SessionUser};
use super::{Cursor, Cx, Handled, View, list, ok, store};
use crate::responder::{Cell, ColumnSpec, Effect, StatementResult};
use crate::sqltok::{Token, TokenKind};

/// Accounts one statement may name.
const MAX_NAMED: usize = 16;
/// Bytes of a name the refusal of a long one shows.
const SHOWN: usize = 70;

/// The refusal of the first account whose user or host is longer than the server keeps.
fn too_long(cx: &Cx<'_>, accounts: &[Account]) -> Option<Handled> {
    let limits = &cx.spec.limits;
    let (value, kind, max) = accounts.iter().find_map(|a| {
        if a.user.chars().count() > limits.user_name {
            Some((&a.user, "user name", limits.user_name))
        } else if a.host.chars().count() > limits.host_name {
            Some((&a.host, "host name", limits.host_name))
        } else {
            None
        }
    })?;
    let mut end = value.len().min(SHOWN);
    while !value.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let max = max.to_string();
    Some(cx.fail(
        "account_name_too_long",
        &[
            ("value", value.get(..end).unwrap_or_default()),
            ("kind", kind),
            ("max", &max),
        ],
    ))
}

/// An account name.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Account {
    user: String,
    host: String,
}

impl Account {
    fn quoted(&self) -> String {
        format!("'{}'@'{}'", self.user, self.host)
    }
}

fn accounts_text(accounts: &[Account]) -> String {
    accounts
        .iter()
        .map(Account::quoted)
        .collect::<Vec<_>>()
        .join(",")
}

/// The login's own account, as the server matches a remote client.
fn own(cx: &Cx<'_>) -> Account {
    Account {
        user: cx.req.session.user.clone(),
        host: "%".into(),
    }
}

/// `user[@host]`, `CURRENT_USER[()]`.
fn account(cx: &Cx<'_>, cur: &mut Cursor<'_>) -> Option<Account> {
    let t = cur.peek()?;
    if t.is_word("current_user") || (t.is_word("user") && cur.peek_at(1)?.is_punct("(")) {
        cur.advance();
        if let Some(inner) = cur.group()
            && !inner.is_empty()
        {
            return None;
        }
        return Some(own(cx));
    }
    // A name longer than an identifier is still a name: the server refuses its length.
    let user = match t.kind {
        TokenKind::String | TokenKind::QuotedIdent => {
            cur.advance();
            t.value.clone()
        }
        TokenKind::Word => {
            cur.advance();
            cur.req.statement.raw.get(t.span.clone())?.to_owned()
        }
        _ => return None,
    };
    if user.len() > 1024 {
        return None;
    }
    let mut host = "%".to_owned();
    if let Some(at) = cur
        .peek()
        .filter(|t| t.kind == TokenKind::Variable && !t.value.starts_with("@@"))
    {
        cur.advance();
        let written = at.value.strip_prefix('@')?;
        host = if written.is_empty() {
            let t = cur.advance()?;
            match t.kind {
                TokenKind::String => t.value.to_ascii_lowercase(),
                _ => t.value.clone(),
            }
        } else {
            written.to_owned()
        };
        if host.len() > 1024 {
            return None;
        }
    }
    Some(Account { user, host })
}

/// What is known about an account.
enum Known<'a> {
    Missing,
    /// One of the reference's, untouched.
    Recorded,
    Session(&'a SessionUser),
}

fn known<'a>(cx: &Cx<'a>, catalog: &'a Catalog, a: &Account) -> Known<'a> {
    if let Some(u) = catalog
        .users
        .iter()
        .find(|u| u.user == a.user && u.host == a.host)
    {
        return if u.dropped {
            Known::Missing
        } else {
            Known::Session(u)
        };
    }
    let recorded = cx.spec.grants.as_ref().is_some_and(|g| {
        g.accounts
            .iter()
            .any(|r| r.user == a.user && r.host == a.host)
    });
    if recorded {
        Known::Recorded
    } else {
        Known::Missing
    }
}

/// The warning of a grant or revoke for each account whose host is a name the server would
/// have to resolve (it runs with `skip_name_resolve`): not an address, and without wildcard.
fn host_notes(cx: &Cx<'_>, accounts: &[Account]) -> Vec<Note> {
    accounts
        .iter()
        .filter(|a| {
            !a.host.contains(['%', '_'])
                && a.host
                    .chars()
                    .any(|c| !c.is_ascii_digit() && !matches!(c, '.' | '/' | ':'))
        })
        .filter_map(|_| cx.note(NoteLevel::Warning, "host_unresolved", &[]))
        .take(MAX_NOTES)
        .collect()
}

/// Whether a recorded account's grants name `database`.
fn recorded_grant_on(cx: &Cx<'_>, a: &Account, database: &str) -> bool {
    let quoted = format!(" ON {}.", quoted_identifier(database));
    cx.spec.grants.as_ref().is_some_and(|g| {
        g.accounts
            .iter()
            .filter(|r| r.user == a.user && r.host == a.host)
            .flat_map(|r| &r.lines)
            .any(|l| l.replace('\\', "").contains(&quoted))
    })
}

fn exists(cx: &Cx<'_>, catalog: &Catalog, a: &Account) -> bool {
    !matches!(known(cx, catalog, a), Known::Missing)
}

/// The account's entry, made from the reference's when there is none yet.
fn entry<'c>(catalog: &'c mut Catalog, a: &Account) -> &'c mut SessionUser {
    let at = catalog
        .users
        .iter()
        .position(|u| u.user == a.user && u.host == a.host);
    let at = at.unwrap_or_else(|| {
        catalog.users.push(SessionUser {
            user: a.user.clone(),
            host: a.host.clone(),
            created: false,
            dropped: false,
            global: Grant::default(),
            dynamic: false,
            scoped: Vec::new(),
            altered: false,
        });
        catalog.users.len().saturating_sub(1)
    });
    // `at` is inside: found by `position` or just pushed.
    &mut catalog.users[at]
}

/// The entry of an account that a grant or a revoke changes. What the reference's account
/// holds is read back from its recorded `SHOW GRANTS` lines; lines that this module would not
/// write byte for byte the same are left alone, and the account's grants are then unknown.
fn changed<'c>(cx: &Cx<'_>, catalog: &'c mut Catalog, a: &Account) -> &'c mut SessionUser {
    let read = matches!(known(cx, catalog, a), Known::Recorded)
        .then(|| taken_apart(cx, a))
        .flatten();
    let unread = read.is_none() && matches!(known(cx, catalog, a), Known::Recorded);
    if let Some(user) = read {
        catalog.users.push(user);
    }
    let user = entry(catalog, a);
    user.altered |= unread;
    user
}

/// The grants of a recorded account, if its lines say nothing this module cannot write.
fn taken_apart(cx: &Cx<'_>, a: &Account) -> Option<SessionUser> {
    let grants = cx.spec.grants.as_ref()?;
    let lines = &grants
        .accounts
        .iter()
        .find(|r| r.user == a.user && r.host == a.host)?
        .lines;
    let to = format!(
        " TO {}@{}",
        quoted_identifier(&a.user),
        quoted_identifier(&a.host)
    );
    let mut user = SessionUser {
        user: a.user.clone(),
        host: a.host.clone(),
        created: false,
        dropped: false,
        global: Grant::default(),
        dynamic: false,
        scoped: Vec::new(),
        altered: false,
    };
    let dynamic = grants.dynamic.join(",");
    let name = |s: &str| {
        s.strip_prefix('`')?
            .strip_suffix('`')
            .map(|s| s.replace("``", "`"))
    };
    for line in lines {
        let (body, option) = match line.strip_suffix(" WITH GRANT OPTION") {
            Some(body) => (body, true),
            None => (line.as_str(), false),
        };
        let body = body.strip_prefix("GRANT ")?.strip_suffix(to.as_str())?;
        let (what, level) = body.split_once(" ON ")?;
        if level == "*.*" && what == dynamic {
            user.dynamic = true;
            continue;
        }
        let grant = Grant {
            all: what == "ALL PRIVILEGES",
            privileges: match what {
                "ALL PRIVILEGES" | "USAGE" => Vec::new(),
                _ => what.split(", ").map(str::to_owned).collect(),
            },
            grant_option: option,
        };
        if grant
            .privileges
            .iter()
            .any(|p| !grants.privileges.contains(p))
        {
            return None;
        }
        if level == "*.*" {
            user.global = grant;
            continue;
        }
        let (database, table) = match level.strip_suffix(".*") {
            Some(database) => (name(database)?, String::new()),
            None => {
                let (database, table) = level.split_once("`.`")?;
                (name(&format!("{database}`"))?, name(&format!("`{table}"))?)
            }
        };
        user.scoped.push(ScopedGrant {
            database,
            table,
            grant,
        });
    }
    (grant_lines(cx, &user) == *lines).then_some(user)
}

fn done(catalog: Catalog, notes: Vec<Note>) -> Handled {
    let Some(stored) = store(catalog) else {
        return Handled::Miss;
    };
    let mut r = ok("write:account", 0, notes);
    r.effects.push(Effect::Commit);
    r.effects.push(stored);
    Handled::one(r)
}

fn create_user_denied(cx: &Cx<'_>) -> Handled {
    cx.fail("create_user_denied", &[("privilege", "CREATE USER")])
}

/// `IDENTIFIED BY '…'`, `IDENTIFIED WITH plugin [BY|AS '…']`. `Err` is the plugin that is not
/// loaded.
fn identified(cx: &Cx<'_>, cur: &mut Cursor<'_>) -> Option<Result<(), String>> {
    if !cur.word("identified") {
        return Some(Ok(()));
    }
    let string = |cur: &mut Cursor<'_>| {
        let t = cur.peek().filter(|t| t.kind == TokenKind::String)?;
        cur.advance();
        Some(t.value.clone())
    };
    if cur.word("by") {
        string(cur)?;
    } else if cur.word("with") {
        let t = cur.advance()?;
        let plugin = match t.kind {
            TokenKind::Word | TokenKind::String | TokenKind::QuotedIdent => {
                t.value.to_ascii_lowercase()
            }
            _ => return None,
        };
        if cur.any(&["by", "as"]) {
            string(cur)?;
        }
        if !cx
            .spec
            .grants
            .as_ref()
            .is_some_and(|g| g.plugins.contains(&plugin))
        {
            return Some(Err(plugin));
        }
    } else {
        return None;
    }
    Some(Ok(()))
}

/// Trailing clauses of `CREATE`/`ALTER USER` that change nothing kept here.
fn options(cur: &Cursor<'_>) -> bool {
    cur.peek().is_none_or(|t| {
        [
            "require",
            "password",
            "account",
            "comment",
            "attribute",
            "failed_login_attempts",
        ]
        .iter()
        .any(|w| t.is_word(w))
    })
}

struct Named {
    accounts: Vec<Account>,
    plugin: Option<String>,
}

fn named<'a>(cx: &Cx<'a>, cur: &mut Cursor<'a>, with_identified: bool) -> Option<Named> {
    let mut out = Named {
        accounts: Vec::new(),
        plugin: None,
    };
    loop {
        out.accounts.push(account(cx, cur)?);
        if with_identified && let Err(plugin) = identified(cx, cur)? {
            out.plugin.get_or_insert(plugin);
        }
        if !cur.punct(",") {
            return Some(out);
        }
        if out.accounts.len() >= MAX_NAMED {
            return None;
        }
    }
}

pub(crate) fn create_user(cx: &Cx<'_>) -> Handled {
    let mut cur = cx.cursor();
    if !cur.words(&["create", "user"]) || cx.spec.grants.is_none() {
        return Handled::No;
    }
    let ine = cur.words(&["if", "not", "exists"]);
    let Some(named) = named(cx, &mut cur, true) else {
        return Handled::No;
    };
    if !options(&cur) {
        return Handled::No;
    }
    if cx.access().is_none() {
        return Handled::No;
    }
    if !cx.global() {
        return create_user_denied(cx);
    }
    if let Some(refusal) = too_long(cx, &named.accounts) {
        return refusal;
    }
    if let Some(plugin) = named.plugin {
        return cx.fail("plugin_not_loaded", &[("plugin", &plugin)]);
    }
    let mut catalog = cx.req.session.catalog.clone();
    let present: Vec<Account> = named
        .accounts
        .iter()
        .filter(|a| exists(cx, &catalog, a))
        .cloned()
        .collect();
    let mut notes = Vec::new();
    if !present.is_empty() {
        if !ine {
            let users = accounts_text(&present);
            return cx.fail(
                "user_operation",
                &[("operation", "CREATE USER"), ("users", &users)],
            );
        }
        for a in &present {
            notes.extend(cx.note(
                NoteLevel::Note,
                "user_exists_note",
                &[("account", &a.quoted())],
            ));
        }
    }
    for a in named.accounts.iter().filter(|a| !present.contains(a)) {
        let user = entry(&mut catalog, a);
        *user = SessionUser {
            user: a.user.clone(),
            host: a.host.clone(),
            created: true,
            dropped: false,
            global: Grant::default(),
            dynamic: false,
            scoped: Vec::new(),
            altered: false,
        };
    }
    done(catalog, notes)
}

pub(crate) fn drop_user(cx: &Cx<'_>) -> Handled {
    let mut cur = cx.cursor();
    if !cur.words(&["drop", "user"]) || cx.spec.grants.is_none() {
        return Handled::No;
    }
    let ife = cur.words(&["if", "exists"]);
    let Some(named) = named(cx, &mut cur, false) else {
        return Handled::No;
    };
    if !cur.done() || cx.access().is_none() {
        return Handled::No;
    }
    if !cx.global() {
        return create_user_denied(cx);
    }
    if let Some(refusal) = too_long(cx, &named.accounts) {
        return refusal;
    }
    let mut catalog = cx.req.session.catalog.clone();
    let (present, missing): (Vec<Account>, Vec<Account>) = named
        .accounts
        .into_iter()
        .partition(|a| exists(cx, &catalog, a));
    let mut notes = Vec::new();
    if !missing.is_empty() {
        if !ife {
            let users = accounts_text(&missing);
            return cx.fail(
                "user_operation",
                &[("operation", "DROP USER"), ("users", &users)],
            );
        }
        for a in &missing {
            notes.extend(cx.note(
                NoteLevel::Note,
                "user_missing_note",
                &[("account", &a.quoted())],
            ));
        }
    }
    for a in &present {
        let user = entry(&mut catalog, a);
        user.dropped = true;
        user.scoped.clear();
        user.global = Grant::default();
    }
    done(catalog, notes)
}

pub(crate) fn alter_user(cx: &Cx<'_>) -> Handled {
    let mut cur = cx.cursor();
    if !cur.words(&["alter", "user"]) || cx.spec.grants.is_none() {
        return Handled::No;
    }
    let ife = cur.words(&["if", "exists"]);
    let Some(named) = named(cx, &mut cur, true) else {
        return Handled::No;
    };
    if !options(&cur) || cx.access().is_none() {
        return Handled::No;
    }
    if !cx.global() && named.accounts.iter().any(|a| *a != own(cx)) {
        return create_user_denied(cx);
    }
    if let Some(refusal) = too_long(cx, &named.accounts) {
        return refusal;
    }
    if let Some(plugin) = named.plugin {
        return cx.fail("plugin_not_loaded", &[("plugin", &plugin)]);
    }
    let catalog = cx.req.session.catalog.clone();
    let missing: Vec<Account> = named
        .accounts
        .iter()
        .filter(|a| !exists(cx, &catalog, a))
        .cloned()
        .collect();
    let mut notes = Vec::new();
    if !missing.is_empty() {
        if !ife {
            let users = accounts_text(&missing);
            return cx.fail(
                "user_operation",
                &[("operation", "ALTER USER"), ("users", &users)],
            );
        }
        for a in &missing {
            notes.extend(cx.note(
                NoteLevel::Note,
                "user_missing_note",
                &[("account", &a.quoted())],
            ));
        }
    }
    done(catalog, notes)
}

pub(crate) fn rename_user(cx: &Cx<'_>) -> Handled {
    if cx.toks.get(1).is_some_and(|t| t.is_word("table")) {
        return super::ddl::rename(cx);
    }
    let mut cur = cx.cursor();
    if !cur.words(&["rename", "user"]) || cx.spec.grants.is_none() {
        return Handled::No;
    }
    let mut pairs = Vec::new();
    loop {
        let Some(from) = account(cx, &mut cur) else {
            return Handled::No;
        };
        if !cur.word("to") {
            return Handled::No;
        }
        let Some(to) = account(cx, &mut cur) else {
            return Handled::No;
        };
        pairs.push((from, to));
        if !cur.punct(",") {
            break;
        }
        if pairs.len() >= MAX_NAMED {
            return Handled::Miss;
        }
    }
    if !cur.done() || cx.access().is_none() {
        return Handled::No;
    }
    if !cx.global() {
        return create_user_denied(cx);
    }
    let named: Vec<Account> = pairs
        .iter()
        .flat_map(|(a, b)| [a.clone(), b.clone()])
        .collect();
    if let Some(refusal) = too_long(cx, &named) {
        return refusal;
    }
    let mut catalog = cx.req.session.catalog.clone();
    let mut failed = Vec::new();
    for (from, to) in pairs {
        if !exists(cx, &catalog, &from) || exists(cx, &catalog, &to) {
            failed.push(from);
            continue;
        }
        let mut moved = match known(cx, &catalog, &from) {
            Known::Session(u) => u.clone(),
            // Its privileges are the reference's, which are not taken apart here.
            _ => {
                let mut u = entry(&mut catalog.clone(), &from).clone();
                u.altered = true;
                u
            }
        };
        let old = entry(&mut catalog, &from);
        old.dropped = true;
        old.scoped.clear();
        old.global = Grant::default();
        moved.user = to.user.clone();
        moved.host = to.host.clone();
        moved.created = true;
        *entry(&mut catalog, &to) = moved;
    }
    if !failed.is_empty() {
        let users = accounts_text(&failed);
        return cx.fail(
            "user_operation",
            &[("operation", "RENAME USER"), ("users", &users)],
        );
    }
    done(catalog, Vec::new())
}

pub(crate) fn set_password(cx: &Cx<'_>) -> Handled {
    let mut cur = cx.cursor();
    if !cur.words(&["set", "password"]) || cx.spec.grants.is_none() {
        return Handled::No;
    }
    let mut target = own(cx);
    if cur.word("for") {
        let Some(a) = account(cx, &mut cur) else {
            return Handled::No;
        };
        target = a;
    }
    if !cur.peek().is_some_and(|t| t.value == "=") {
        return Handled::No;
    }
    cur.advance();
    // `PASSWORD('…')` was removed: the reference answers a syntax error.
    if cur.peek().is_some_and(|t| t.is_word("password")) {
        let Some(t) = cur.peek() else {
            return Handled::No;
        };
        return syntax_near(cx, t);
    }
    if !cur.peek().is_some_and(|t| t.kind == TokenKind::String) || cx.access().is_none() {
        return Handled::No;
    }
    cur.advance();
    if !cur.done() && !cur.words(&["retain", "current", "password"]) {
        return Handled::No;
    }
    if target != own(cx) && !cx.global() {
        return cx.deny_database("mysql");
    }
    if let Some(refusal) = too_long(cx, std::slice::from_ref(&target)) {
        return refusal;
    }
    if !exists(cx, &cx.req.session.catalog, &target) {
        return cx.fail("password_no_user", &[]);
    }
    done(cx.req.session.catalog.clone(), Vec::new())
}

/// The syntax error the reference reports at token `t`.
fn syntax_near(cx: &Cx<'_>, t: &Token) -> Handled {
    let tail = cx.req.statement.raw.get(t.span.start..).unwrap_or_default();
    let mut end = tail.len().min(80);
    while !tail.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let near = tail.get(..end).unwrap_or_default();
    let line = cx
        .req
        .statement
        .raw
        .get(..t.span.start)
        .map_or(1, |s| s.matches('\n').count().saturating_add(1))
        .to_string();
    cx.fail("syntax", &[("near", near), ("line", &line)])
}

/// The level of a grant.
enum Level {
    Global,
    Database(String),
    Table(String, String),
}

struct Privileges {
    all: bool,
    listed: Vec<String>,
    /// Dynamic privileges listed, which only `*.*` takes.
    dynamic: Vec<String>,
    grant_option: bool,
    proxy: bool,
}

/// `priv [, priv] …` up to `ON`.
fn privileges(cx: &Cx<'_>, items: &[Token]) -> Option<Privileges> {
    let grants = cx.spec.grants.as_ref()?;
    let mut out = Privileges {
        all: false,
        listed: Vec::new(),
        dynamic: Vec::new(),
        grant_option: false,
        proxy: false,
    };
    for item in list(items) {
        if item.iter().any(|t| t.kind != TokenKind::Word) {
            return None;
        }
        let name = item
            .iter()
            .map(|t| t.value.to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(" ");
        match name.as_str() {
            "ALL" | "ALL PRIVILEGES" => out.all = true,
            "USAGE" => {}
            "GRANT OPTION" => out.grant_option = true,
            "PROXY" => out.proxy = true,
            _ if grants.privileges.contains(&name) => out.listed.push(name),
            _ if grants.dynamic.contains(&name) => out.dynamic.push(name),
            _ => return None,
        }
    }
    Some(out)
}

/// The refusal of privileges that the level of a grant or revoke does not take, which the
/// server makes before it looks for the accounts.
fn wrong_level(cx: &Cx<'_>, p: &Privileges, level: &Level) -> Option<Handled> {
    let grants = cx.spec.grants.as_ref()?;
    let table = match level {
        Level::Global => {
            // Dynamic privileges listed one by one are not handled.
            return (!p.dynamic.is_empty()).then_some(Handled::No);
        }
        Level::Database(_) => false,
        Level::Table(..) => true,
    };
    if table
        && !grants.table_privileges.is_empty()
        && p.listed
            .iter()
            .any(|x| !grants.table_privileges.contains(x))
    {
        return Some(cx.fail("illegal_table_grant", &[]));
    }
    p.dynamic.first().map(|name| {
        // On a table the server names the table, not the privilege.
        let name = match level {
            Level::Table(_, table) => table,
            _ => name,
        };
        cx.fail("illegal_privilege_level", &[("name", name)])
    })
}

/// Privileges that exist only on `*.*`, refused on a database.
fn database_level(cx: &Cx<'_>, p: &Privileges, level: &Level) -> Option<Handled> {
    let grants = cx.spec.grants.as_ref()?;
    (matches!(level, Level::Database(_)) && p.listed.iter().any(|x| grants.global_only.contains(x)))
        .then(|| cx.fail("database_grant_global", &[]))
}

/// `*.*`, `*`, `db.*`, `db.t`, `t`. `None`: a level this module does not read; `Err`: no
/// database selected.
fn level(cx: &Cx<'_>, cur: &mut Cursor<'_>) -> Option<Result<Level, ()>> {
    cur.word("table");
    let star = |cur: &mut Cursor<'_>| {
        let found = cur.peek().is_some_and(|t| t.value == "*");
        if found {
            cur.advance();
        }
        found
    };
    let current = || cx.req.session.database.clone().ok_or(());
    if star(cur) {
        if cur.punct(".") {
            return star(cur).then_some(Ok(Level::Global));
        }
        return Some(current().map(Level::Database));
    }
    let first = cur.ident()?;
    if cur.punct(".") {
        if star(cur) {
            return Some(Ok(Level::Database(first)));
        }
        let table = cur.ident()?;
        return Some(Ok(Level::Table(first, table)));
    }
    Some(current().map(|d| Level::Table(d, first)))
}

fn add(grant: &mut Grant, p: &Privileges, with_grant_option: bool) {
    grant.all |= p.all;
    for name in &p.listed {
        if !grant.privileges.contains(name) {
            grant.privileges.push(name.clone());
        }
    }
    grant.grant_option |= with_grant_option || p.grant_option;
}

fn scoped<'u>(user: &'u mut SessionUser, database: &str, table: &str) -> &'u mut Grant {
    let at = user
        .scoped
        .iter()
        .position(|s| s.database == database && s.table == table);
    let at = at.unwrap_or_else(|| {
        user.scoped.push(ScopedGrant {
            database: database.to_owned(),
            table: table.to_owned(),
            grant: Grant::default(),
        });
        user.scoped.len().saturating_sub(1)
    });
    // `at` is inside: found by `position` or just pushed.
    &mut user.scoped[at].grant
}

pub(crate) fn grant(cx: &Cx<'_>) -> Handled {
    let mut cur = cx.cursor();
    if !cur.word("grant") || cx.spec.grants.is_none() {
        return Handled::No;
    }
    let rest = cur.rest();
    let Some(on) = super::at_depth0(rest, |t| t.is_word("on")) else {
        return Handled::No;
    };
    let Some(p) = privileges(cx, rest.get(..on).unwrap_or_default()) else {
        return Handled::No;
    };
    cur.at = cur.at.saturating_add(on).saturating_add(1);
    if cx.access().is_none() {
        return Handled::No;
    }
    if p.proxy {
        let user = cx.req.session.user.clone();
        let ip = cx.req.conn.peer.ip().to_string();
        return cx.fail("proxy_denied", &[("user", &user), ("ip", &ip)]);
    }
    let level = match level(cx, &mut cur) {
        Some(Ok(l)) => l,
        Some(Err(())) => return cx.no_database(),
        None => return Handled::No,
    };
    if !cur.word("to") {
        return Handled::No;
    }
    let Some(named) = named(cx, &mut cur, false) else {
        return Handled::No;
    };
    // `IDENTIFIED` after the accounts was removed from `GRANT`.
    if let Some(t) = cur.peek().filter(|t| t.is_word("identified")) {
        return syntax_near(cx, t);
    }
    let with_grant_option = cur.words(&["with", "grant", "option"]);
    if !cur.done() {
        return Handled::No;
    }
    if let Some(refusal) = wrong_level(cx, &p, &level) {
        return refusal;
    }
    if let Some(refusal) = too_long(cx, &named.accounts) {
        return refusal;
    }
    if !cx.global() {
        return match &level {
            Level::Global => cx.fail("global_access_denied", &[("user", &cx.req.session.user)]),
            Level::Database(d) | Level::Table(d, _) => cx.deny_database(d),
        };
    }
    let mut catalog = cx.req.session.catalog.clone();
    if named.accounts.iter().any(|a| !exists(cx, &catalog, a)) {
        return cx.fail("grant_creates_user", &[]);
    }
    if let Some(refusal) = database_level(cx, &p, &level) {
        return refusal;
    }
    // A grant that lets the account make the table is given before the table exists.
    if let Level::Table(database, table) = &level
        && !(p.all || p.listed.iter().any(|n| n == "CREATE"))
        && matches!(cx.view(database, table), View::Missing | View::NoDatabase)
    {
        return cx.fail("no_such_table", &[("db", database), ("table", table)]);
    }
    for a in &named.accounts {
        let user = changed(cx, &mut catalog, a);
        match &level {
            Level::Global => {
                user.dynamic |= p.all;
                add(&mut user.global, &p, with_grant_option);
            }
            Level::Database(d) => add(scoped(user, d, ""), &p, with_grant_option),
            Level::Table(d, t) => add(scoped(user, d, t), &p, with_grant_option),
        }
    }
    let notes = host_notes(cx, &named.accounts);
    done(catalog, notes)
}

pub(crate) fn revoke(cx: &Cx<'_>) -> Handled {
    let mut cur = cx.cursor();
    if !cur.word("revoke") || cx.spec.grants.is_none() || cur.words(&["if", "exists"]) {
        return Handled::No;
    }
    // `REVOKE ALL [PRIVILEGES], GRANT OPTION FROM …`.
    let mut all = cur;
    if all.word("all") {
        all.word("privileges");
        if all.punct(",") && all.words(&["grant", "option", "from"]) {
            let Some(named) = named(cx, &mut all, false) else {
                return Handled::No;
            };
            if !all.done() || cx.access().is_none() {
                return Handled::No;
            }
            if !cx.global() {
                return create_user_denied(cx);
            }
            return revoke_everything(cx, &named.accounts);
        }
    }
    let rest = cur.rest();
    let Some(on) = super::at_depth0(rest, |t| t.is_word("on")) else {
        return Handled::No;
    };
    let Some(p) = privileges(cx, rest.get(..on).unwrap_or_default()) else {
        return Handled::No;
    };
    cur.at = cur.at.saturating_add(on).saturating_add(1);
    let level = match level(cx, &mut cur) {
        Some(Ok(l)) => l,
        Some(Err(())) => return cx.no_database(),
        None => return Handled::No,
    };
    if !cur.word("from") {
        return Handled::No;
    }
    let Some(named) = named(cx, &mut cur, false) else {
        return Handled::No;
    };
    if !cur.done() || cx.access().is_none() || p.proxy {
        return Handled::No;
    }
    if let Some(refusal) = wrong_level(cx, &p, &level)
        .or_else(|| too_long(cx, &named.accounts))
        .or_else(|| database_level(cx, &p, &level).filter(|_| cx.global()))
    {
        return refusal;
    }
    // `REVOKE ALL ON *.*` takes every grant, those on databases and tables too, and asks for
    // the privilege that the form without `ON` asks for.
    if p.all && matches!(level, Level::Global) {
        return if cx.global() {
            revoke_everything(cx, &named.accounts)
        } else {
            create_user_denied(cx)
        };
    }
    if !cx.global() {
        return match &level {
            Level::Global => cx.fail("global_access_denied", &[("user", &cx.req.session.user)]),
            Level::Database(d) | Level::Table(d, _) => cx.deny_database(d),
        };
    }
    let mut catalog = cx.req.session.catalog.clone();
    for a in &named.accounts {
        if !exists(cx, &catalog, a) {
            return cx.fail("no_grant", &[("user", &a.user), ("host", &a.host)]);
        }
        if matches!(known(cx, &catalog, a), Known::Recorded) && taken_apart(cx, a).is_none() {
            // What this account holds could not be read from its lines: after a global
            // revoke its grants are no longer known, and only a database it never had a
            // grant on is answered.
            match &level {
                Level::Global => {
                    entry(&mut catalog, a).altered = true;
                    continue;
                }
                Level::Database(d) if !recorded_grant_on(cx, a, d) => {
                    return cx.fail("no_grant", &[("user", &a.user), ("host", &a.host)]);
                }
                _ => return Handled::Miss,
            }
        }
        let user = changed(cx, &mut catalog, a);
        let remove = |g: &mut Grant| {
            // `ALL` on a database or a table.
            if p.all {
                g.all = false;
                g.privileges.clear();
            }
            g.privileges.retain(|n| !p.listed.contains(n));
            if p.grant_option {
                g.grant_option = false;
            }
        };
        match &level {
            Level::Global => {
                // A partial revoke of `ALL` is not worked out.
                if user.global.all {
                    return Handled::Miss;
                }
                remove(&mut user.global);
            }
            Level::Database(d) | Level::Table(d, _) => {
                let table = match &level {
                    Level::Table(_, t) => t.as_str(),
                    _ => "",
                };
                let at = user
                    .scoped
                    .iter()
                    .position(|s| s.database == *d && s.table == table);
                let none = |cx: &Cx<'_>| {
                    if table.is_empty() {
                        cx.fail("no_grant", &[("user", &a.user), ("host", &a.host)])
                    } else {
                        cx.fail(
                            "no_such_grant_table",
                            &[("user", &a.user), ("host", &a.host), ("table", table)],
                        )
                    }
                };
                let Some(at) = at else {
                    return none(cx);
                };
                if let Some(s) = user.scoped.get_mut(at) {
                    if s.grant.all && !p.all {
                        return Handled::Miss;
                    }
                    // Every privilege named must be held there.
                    if !p.all
                        && (p.listed.iter().any(|n| !s.grant.privileges.contains(n))
                            || (p.grant_option && !s.grant.grant_option))
                    {
                        return none(cx);
                    }
                    remove(&mut s.grant);
                    if s.grant.is_empty() {
                        user.scoped.remove(at);
                    }
                }
            }
        }
    }
    // `REVOKE ALL` is not warned of, a revoke of named privileges is.
    let notes = if p.all {
        Vec::new()
    } else {
        host_notes(cx, &named.accounts)
    };
    done(catalog, notes)
}

fn revoke_everything(cx: &Cx<'_>, accounts: &[Account]) -> Handled {
    let mut catalog = cx.req.session.catalog.clone();
    if accounts.iter().any(|a| !exists(cx, &catalog, a)) {
        return cx.fail("revoke_no_user", &[]);
    }
    for a in accounts {
        let user = entry(&mut catalog, a);
        user.global = Grant::default();
        user.dynamic = false;
        user.scoped.clear();
        user.altered = false;
    }
    done(catalog, Vec::new())
}

fn quoted_identifier(s: &str) -> String {
    format!("`{}`", s.replace('`', "``"))
}

/// The lines of `SHOW GRANTS` for an account of the session.
fn grant_lines(cx: &Cx<'_>, user: &SessionUser) -> Vec<String> {
    let Some(grants) = cx.spec.grants.as_ref() else {
        return Vec::new();
    };
    let ordered = |g: &Grant| -> String {
        grants
            .privileges
            .iter()
            .filter(|p| g.privileges.contains(p))
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    };
    let to = format!(
        "TO {}@{}",
        quoted_identifier(&user.user),
        quoted_identifier(&user.host)
    );
    let option = |g: &Grant| {
        if g.grant_option {
            " WITH GRANT OPTION"
        } else {
            ""
        }
    };
    let global = &user.global;
    let listed = if global.all {
        grants.privileges.join(", ")
    } else if global.privileges.is_empty() {
        "USAGE".to_owned()
    } else {
        ordered(global)
    };
    let mut out = vec![format!("GRANT {listed} ON *.* {to}{}", option(global))];
    if user.dynamic && !grants.dynamic.is_empty() {
        out.push(format!(
            "GRANT {} ON *.* {to}{}",
            grants.dynamic.join(","),
            option(global)
        ));
    }
    let mut scoped: Vec<&ScopedGrant> = user.scoped.iter().collect();
    scoped.sort_by_key(|s| (!s.table.is_empty(), s.database.clone(), s.table.clone()));
    for s in scoped {
        let what = if s.grant.all {
            "ALL PRIVILEGES".to_owned()
        } else if s.grant.privileges.is_empty() {
            "USAGE".to_owned()
        } else {
            ordered(&s.grant)
        };
        let level = if s.table.is_empty() {
            format!("{}.*", quoted_identifier(&s.database))
        } else {
            format!(
                "{}.{}",
                quoted_identifier(&s.database),
                quoted_identifier(&s.table)
            )
        };
        out.push(format!("GRANT {what} ON {level} {to}{}", option(&s.grant)));
    }
    out
}

fn grant_rows(cx: &Cx<'_>, a: &Account, column: &ColumnSpec, lines: Vec<String>) -> Handled {
    let mut column = column.clone();
    column.name = super::value::literal_template(
        &column
            .name
            .as_str()
            .replace("{user}", &a.user)
            .replace("{host}", &a.host),
    );
    let rows = lines
        .into_iter()
        .map(|l| vec![Cell::Value(l.into_bytes())])
        .collect();
    let columns = vec![crate::responder::column_def(
        &column,
        &crate::responder::Subst {
            req: cx.req,
            captures: &[],
            rows: 0,
        },
        None,
    )];
    Handled::one(StatementResult::with_rows(
        "catalog:show_grants",
        columns,
        rows,
    ))
}

/// `SHOW GRANTS [FOR account]` and `SHOW CREATE USER` of an account that is not there.
pub(crate) fn show(cx: &Cx<'_>) -> Handled {
    let Some(grants) = cx.spec.grants.as_ref() else {
        return Handled::No;
    };
    let mut cur = cx.cursor();
    if !cur.word("show") {
        return Handled::No;
    }
    let create = cur.words(&["create", "user"]);
    if !create && !cur.word("grants") {
        return Handled::No;
    }
    let target = if create || cur.word("for") {
        let Some(a) = account(cx, &mut cur) else {
            return Handled::No;
        };
        a
    } else {
        own(cx)
    };
    if !cur.done() || cx.access().is_none() {
        return Handled::No;
    }
    if let Some(refusal) = too_long(cx, std::slice::from_ref(&target)) {
        return refusal;
    }
    let mine = target == own(cx);
    let catalog = &cx.req.session.catalog;
    if !mine && !cx.global() {
        if create {
            return cx.deny_database("mysql");
        }
        // `erp_app@localhost` does not exist and is its own name; anything else needs the
        // `mysql` tables.
        if target.user == cx.req.session.user {
            return cx.fail(
                "no_grant",
                &[("user", &target.user), ("host", &target.host)],
            );
        }
        return cx.deny_table("SELECT", "user");
    }
    match known(cx, catalog, &target) {
        Known::Missing if create => {
            let users = target.quoted();
            cx.fail(
                "user_operation",
                &[("operation", "SHOW CREATE USER"), ("users", &users)],
            )
        }
        Known::Missing => cx.fail(
            "no_grant",
            &[("user", &target.user), ("host", &target.host)],
        ),
        _ if create => Handled::No,
        Known::Recorded => {
            let line = grants
                .accounts
                .iter()
                .find(|r| r.user == target.user && r.host == target.host);
            match line {
                Some(a) => grant_rows(cx, &target, &grants.column, a.lines.clone()),
                None => Handled::Miss,
            }
        }
        Known::Session(u) if u.altered => Handled::Miss,
        Known::Session(u) => {
            let lines = grant_lines(cx, u);
            grant_rows(cx, &target, &grants.column, lines)
        }
    }
}
