//! Per-actor state: the tables an actor creates.
//!
//! Attack tools create a scratch table, run something into it and read it back (`CREATE
//! TABLE t(x text)`, `COPY t FROM PROGRAM …`, `SELECT * FROM t`, `DROP TABLE t`). Answering
//! each statement alone would contradict itself; here the tables an actor created exist for
//! that actor, in this session and the next ones, within the descriptor's bounds. Only tables
//! the actor created are answered from here: everything else goes to the dialect. Every tag,
//! type, notice and error comes from the descriptor and the persona (rule R1). Nothing is
//! executed: statements are recognised from tokens in a few fixed shapes, anything else is
//! not ours.

use std::sync::Arc;

use rsh_proto_postgres::sqltok::{Token, TokenKind};
use serde::{Deserialize, Serialize};

use super::descriptor::{ActorStateSpec, NoticeSpec, TypeSpec};

/// One column.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Column {
    /// Name.
    pub name: String,
    /// Type as declared.
    pub type_name: String,
    /// Type OID.
    pub oid: u32,
    /// Type size.
    pub size: i16,
}

/// One table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Table {
    /// Name.
    pub name: String,
    /// Table OID reported in row descriptions.
    pub oid: u32,
    /// Columns.
    pub columns: Vec<Column>,
    /// Rows, text values (`None`: NULL).
    pub rows: Vec<Vec<Option<String>>>,
}

/// An actor's tables, as stored.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TablesState {
    /// Tables in creation order.
    pub tables: Vec<Table>,
    /// Next table OID offset.
    #[serde(default)]
    pub next: u32,
}

/// A recognised statement on the actor's tables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TableOp {
    /// `CREATE TABLE [IF NOT EXISTS] name (col type, …)`.
    Create {
        /// Table.
        name: String,
        /// `IF NOT EXISTS`.
        if_not_exists: bool,
        /// Columns: name and declared type (lower case, one or two words).
        columns: Vec<(String, String)>,
    },
    /// `DROP TABLE [IF EXISTS] a, b`.
    Drop {
        /// Tables.
        names: Vec<String>,
        /// `IF EXISTS`.
        if_exists: bool,
    },
    /// `INSERT INTO name [(cols)] VALUES (…), (…)` with literal values.
    Insert {
        /// Table.
        name: String,
        /// Column list, when given.
        columns: Option<Vec<String>>,
        /// Rows.
        rows: Vec<Vec<Option<String>>>,
    },
    /// `SELECT * | cols FROM name [LIMIT n]`.
    Select {
        /// Table.
        name: String,
        /// Columns (`None`: `*`).
        columns: Option<Vec<String>>,
        /// `LIMIT`.
        limit: Option<usize>,
    },
}

/// A column of a result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutColumn {
    /// Name.
    pub name: String,
    /// Table OID.
    pub table_oid: u32,
    /// Attribute number.
    pub attnum: i16,
    /// Type.
    pub ty: TypeSpec,
}

/// A row description and its rows; `None` in a row is SQL NULL.
pub type OutRows = (Vec<OutColumn>, Vec<Vec<Option<String>>>);

/// What a recognised statement gets, in neutral terms (the responder turns it into the
/// engine's result).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TableAnswer {
    /// A result: notices, optional rows, a tag.
    Done {
        /// Notices: resolved fields.
        notices: Vec<Vec<(u8, String)>>,
        /// Row description and rows (`None`: no rows).
        rows: Option<OutRows>,
        /// Command tag.
        tag: String,
    },
    /// The persona error `key` with `name`.
    Error {
        /// Persona error key.
        key: String,
        /// The `name` variable.
        name: String,
    },
}

/// An actor's tables during one session.
#[derive(Debug)]
pub struct ActorTables {
    spec: Arc<ActorStateSpec>,
    ident_max: usize,
    first_oid: u32,
    state: TablesState,
    dirty: bool,
}

/// Words that end a column type in a column definition.
const TYPE_STOP: &[&str] = &[
    "not",
    "null",
    "default",
    "primary",
    "references",
    "unique",
    "check",
    "collate",
    "constraint",
    "generated",
];
/// Words that start a table constraint instead of a column.
const TABLE_CONSTRAINT: &[&str] = &[
    "constraint",
    "primary",
    "unique",
    "check",
    "foreign",
    "exclude",
    "like",
];

fn significant(tokens: &[Token]) -> &[Token] {
    let mut t = tokens;
    while let Some((last, rest)) = t.split_last() {
        if last.is_punct(";") {
            t = rest;
        } else {
            break;
        }
    }
    t
}

fn is_ident(t: &Token) -> bool {
    matches!(t.kind, TokenKind::Word | TokenKind::QuotedIdent)
}

/// A possibly qualified name starting at `i`: the last part and the index after it.
fn name_at(t: &[Token], i: usize) -> Option<(String, usize)> {
    let mut i = i;
    let mut last = t.get(i).filter(|x| is_ident(x))?.value.clone();
    i = i.checked_add(1)?;
    while t.get(i).is_some_and(|x| x.is_punct(".")) {
        let next = t.get(i.checked_add(1)?).filter(|x| is_ident(x))?;
        last = next.value.clone();
        i = i.checked_add(2)?;
    }
    Some((last, i))
}

fn word_at(t: &[Token], i: usize, w: &str) -> bool {
    t.get(i).is_some_and(|x| x.is_word(w))
}

/// Splits `t[open+1..close]` (inside parentheses at `open`) by top-level commas; returns the
/// parts and the index after the closing parenthesis.
fn paren_list(t: &[Token], open: usize) -> Option<(Vec<&[Token]>, usize)> {
    if !t.get(open)?.is_punct("(") {
        return None;
    }
    let mut depth = 0usize;
    let mut parts = Vec::new();
    let mut start = open.checked_add(1)?;
    let mut i = start;
    while let Some(tok) = t.get(i) {
        if tok.is_punct("(") || tok.is_punct("[") {
            depth = depth.checked_add(1)?;
        } else if tok.is_punct(")") || tok.is_punct("]") {
            if depth == 0 {
                parts.push(t.get(start..i)?);
                return Some((parts, i.checked_add(1)?));
            }
            depth = depth.checked_sub(1)?;
        } else if tok.is_punct(",") && depth == 0 {
            parts.push(t.get(start..i)?);
            start = i.checked_add(1)?;
        }
        i = i.checked_add(1)?;
    }
    None
}

fn literal(part: &[Token]) -> Option<Option<String>> {
    match part {
        [v] if v.kind == TokenKind::String || v.kind == TokenKind::Number => {
            Some(Some(v.value.clone()))
        }
        [v] if v.is_word("null") => Some(None),
        [sign, v] if sign.is_punct("-") && v.kind == TokenKind::Number => {
            Some(Some(format!("-{}", v.value)))
        }
        _ => None,
    }
}

fn parse_create(t: &[Token]) -> Option<TableOp> {
    let mut i = 1usize;
    while t.get(i).is_some_and(|x| {
        ["temp", "temporary", "unlogged"]
            .iter()
            .any(|w| x.is_word(w))
    }) {
        i = i.checked_add(1)?;
    }
    if !word_at(t, i, "table") {
        return None;
    }
    i = i.checked_add(1)?;
    let mut if_not_exists = false;
    if word_at(t, i, "if") && word_at(t, i.checked_add(1)?, "not") {
        if !word_at(t, i.checked_add(2)?, "exists") {
            return None;
        }
        if_not_exists = true;
        i = i.checked_add(3)?;
    }
    let (name, i) = name_at(t, i)?;
    let (parts, end) = paren_list(t, i)?;
    if end != t.len() {
        return None;
    }
    let mut columns = Vec::new();
    for part in parts {
        let first = part.first()?;
        if first.kind == TokenKind::Word && TABLE_CONSTRAINT.contains(&first.value.as_str()) {
            continue;
        }
        if !is_ident(first) {
            return None;
        }
        let mut words: Vec<&str> = Vec::new();
        for tok in part.get(1..)? {
            if tok.kind != TokenKind::Word || TYPE_STOP.contains(&tok.value.as_str()) {
                break;
            }
            if words.len() == 2 {
                break;
            }
            words.push(&tok.value);
        }
        let ty = words.first()?;
        let two = words.get(1).map(|w| format!("{ty} {w}"));
        columns.push((first.value.clone(), two.unwrap_or_else(|| (*ty).to_owned())));
    }
    if columns.is_empty() {
        return None;
    }
    Some(TableOp::Create {
        name,
        if_not_exists,
        columns,
    })
}

fn parse_drop(t: &[Token]) -> Option<TableOp> {
    if !word_at(t, 1, "table") {
        return None;
    }
    let mut i = 2usize;
    let mut if_exists = false;
    if word_at(t, i, "if") {
        if !word_at(t, 3, "exists") {
            return None;
        }
        if_exists = true;
        i = 4;
    }
    let mut names = Vec::new();
    loop {
        let (n, next) = name_at(t, i)?;
        names.push(n);
        i = next;
        if t.get(i).is_some_and(|x| x.is_punct(",")) {
            i = i.checked_add(1)?;
            continue;
        }
        break;
    }
    if word_at(t, i, "cascade") || word_at(t, i, "restrict") {
        i = i.checked_add(1)?;
    }
    (i == t.len()).then_some(TableOp::Drop { names, if_exists })
}

fn parse_insert(t: &[Token]) -> Option<TableOp> {
    if !word_at(t, 1, "into") {
        return None;
    }
    let (name, mut i) = name_at(t, 2)?;
    let mut columns = None;
    if t.get(i).is_some_and(|x| x.is_punct("(")) {
        let (parts, end) = paren_list(t, i)?;
        let mut cols = Vec::new();
        for p in parts {
            match p {
                [c] if is_ident(c) => cols.push(c.value.clone()),
                _ => return None,
            }
        }
        columns = Some(cols);
        i = end;
    }
    if !word_at(t, i, "values") {
        return None;
    }
    i = i.checked_add(1)?;
    let mut rows = Vec::new();
    loop {
        let (parts, end) = paren_list(t, i)?;
        let mut row = Vec::new();
        for p in parts {
            row.push(literal(p)?);
        }
        rows.push(row);
        i = end;
        if t.get(i).is_some_and(|x| x.is_punct(",")) {
            i = i.checked_add(1)?;
            continue;
        }
        break;
    }
    (i == t.len()).then_some(TableOp::Insert {
        name,
        columns,
        rows,
    })
}

fn parse_select(t: &[Token]) -> Option<TableOp> {
    let mut i = 1usize;
    let columns = if t.get(1).is_some_and(|x| x.is_punct("*")) {
        i = 2;
        None
    } else {
        let mut cols = Vec::new();
        loop {
            let c = t.get(i).filter(|x| is_ident(x))?;
            if c.is_word("from") {
                return None;
            }
            cols.push(c.value.clone());
            i = i.checked_add(1)?;
            if t.get(i).is_some_and(|x| x.is_punct(",")) {
                i = i.checked_add(1)?;
                continue;
            }
            break;
        }
        Some(cols)
    };
    if !word_at(t, i, "from") {
        return None;
    }
    let (name, mut i) = name_at(t, i.checked_add(1)?)?;
    let mut limit = None;
    if word_at(t, i, "limit") {
        let n = t.get(i.checked_add(1)?)?;
        if n.kind != TokenKind::Number {
            return None;
        }
        limit = Some(n.value.parse::<usize>().ok()?);
        i = i.checked_add(2)?;
    }
    (i == t.len()).then_some(TableOp::Select {
        name,
        columns,
        limit,
    })
}

/// Recognises a statement on tables, from its tokens.
pub fn parse(tokens: &[Token]) -> Option<TableOp> {
    let t = significant(tokens);
    let first = t.first()?;
    match first.value.as_str() {
        "create" if first.kind == TokenKind::Word => parse_create(t),
        "drop" if first.kind == TokenKind::Word => parse_drop(t),
        "insert" if first.kind == TokenKind::Word => parse_insert(t),
        "select" if first.kind == TokenKind::Word => parse_select(t),
        _ => None,
    }
}

fn notice(spec: &NoticeSpec, name: &str) -> Vec<(u8, String)> {
    spec.fields
        .iter()
        .filter_map(|(c, v)| {
            c.as_bytes()
                .first()
                .map(|b| (*b, v.replace("{name}", name)))
        })
        .collect()
}

fn rows_tag(tag: &str, rows: usize) -> String {
    tag.replace("{rows}", &rows.to_string())
}

impl ActorTables {
    /// An actor's tables: `stored` as loaded (anything unreadable starts empty).
    /// `ident_max` cuts names as the persona cuts identifiers.
    pub fn new(
        spec: Arc<ActorStateSpec>,
        ident_max: usize,
        stored: Option<serde_json::Value>,
    ) -> Self {
        let first_oid = spec.first_table_oid;
        let mut state: TablesState = stored
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        state.tables.truncate(spec.max_tables);
        Self {
            spec,
            ident_max: ident_max.max(1),
            first_oid,
            state,
            dirty: false,
        }
    }

    /// Whether the state changed since it was loaded.
    pub fn dirty(&self) -> bool {
        self.dirty
    }

    /// The state to store.
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(&self.state).unwrap_or(serde_json::Value::Null)
    }

    /// Tables now.
    #[cfg(test)]
    pub fn tables(&self) -> &[Table] {
        &self.state.tables
    }

    fn cut(&self, name: &str) -> String {
        let mut end = name.len().min(self.ident_max);
        while !name.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        name.get(..end).unwrap_or_default().to_owned()
    }

    fn find(&self, name: &str) -> Option<usize> {
        let n = self.cut(name);
        self.state.tables.iter().position(|t| t.name == n)
    }

    fn encoded_len(state: &TablesState) -> usize {
        serde_json::to_vec(state).map_or(usize::MAX, |v| v.len())
    }

    fn error(key: &str, name: &str) -> TableAnswer {
        TableAnswer::Error {
            key: key.to_owned(),
            name: name.to_owned(),
        }
    }

    /// Applies a change when it fits the bounds; the full error otherwise.
    fn commit(&mut self, next: TablesState, name: &str) -> Option<TableAnswer> {
        if Self::encoded_len(&next) > self.spec.max_bytes {
            return Some(Self::error(&self.spec.errors.full, name));
        }
        self.state = next;
        self.dirty = true;
        None
    }

    /// The answer to `op`, or `None` when it is not about the actor's tables. With `apply`
    /// false (a `Parse` description) nothing changes.
    pub fn answer(&mut self, op: &TableOp, apply: bool) -> Option<TableAnswer> {
        let spec = self.spec.clone();
        match op {
            TableOp::Create {
                name,
                if_not_exists,
                columns,
            } => {
                let name = self.cut(name);
                if self.find(&name).is_some() {
                    if *if_not_exists {
                        return Some(TableAnswer::Done {
                            notices: vec![notice(&spec.exists_notice, &name)],
                            rows: None,
                            tag: spec.tags.create.clone(),
                        });
                    }
                    return Some(Self::error(&spec.errors.exists, &name));
                }
                let mut cols = Vec::new();
                for (c, ty) in columns {
                    let Some(t) = spec.types.get(ty) else {
                        return Some(Self::error(&spec.errors.unknown_type, ty));
                    };
                    cols.push(Column {
                        name: self.cut(c),
                        type_name: ty.clone(),
                        oid: t.oid,
                        size: t.size,
                    });
                }
                if cols.len() > spec.max_columns || self.state.tables.len() >= spec.max_tables {
                    return Some(Self::error(&spec.errors.full, &name));
                }
                let done = TableAnswer::Done {
                    notices: Vec::new(),
                    rows: None,
                    tag: spec.tags.create.clone(),
                };
                if !apply {
                    return Some(done);
                }
                let mut next = self.state.clone();
                next.tables.push(Table {
                    name: name.clone(),
                    oid: self.first_oid.saturating_add(next.next),
                    columns: cols,
                    rows: Vec::new(),
                });
                next.next = next.next.saturating_add(1);
                Some(self.commit(next, &name).unwrap_or(done))
            }
            TableOp::Drop { names, if_exists } => {
                let missing: Vec<String> = names
                    .iter()
                    .filter(|n| self.find(n).is_none())
                    .map(|n| self.cut(n))
                    .collect();
                if !missing.is_empty() && !*if_exists {
                    return None;
                }
                let notices = missing
                    .iter()
                    .map(|n| notice(&spec.drop_missing_notice, n))
                    .collect();
                if apply {
                    let cut: Vec<String> = names.iter().map(|n| self.cut(n)).collect();
                    let before = self.state.tables.len();
                    self.state.tables.retain(|t| !cut.contains(&t.name));
                    if self.state.tables.len() != before {
                        self.dirty = true;
                    }
                }
                Some(TableAnswer::Done {
                    notices,
                    rows: None,
                    tag: spec.tags.drop.clone(),
                })
            }
            TableOp::Insert {
                name,
                columns,
                rows,
            } => {
                let idx = self.find(name)?;
                let table = self.state.tables.get(idx)?;
                let width = table.columns.len();
                let positions: Vec<usize> = match columns {
                    None => (0..width).collect(),
                    Some(cols) => {
                        let mut p = Vec::new();
                        for c in cols {
                            let c = self.cut(c);
                            p.push(table.columns.iter().position(|x| x.name == c)?);
                        }
                        p
                    }
                };
                if rows.iter().any(|r| r.len() != positions.len()) {
                    return None;
                }
                let done = TableAnswer::Done {
                    notices: Vec::new(),
                    rows: None,
                    tag: rows_tag(&spec.tags.insert, rows.len()),
                };
                if !apply {
                    return Some(done);
                }
                let mut next = self.state.clone();
                let t = next.tables.get_mut(idx)?;
                for r in rows {
                    if t.rows.len() >= spec.max_rows {
                        break;
                    }
                    let mut full = vec![None; width];
                    for (v, p) in r.iter().zip(&positions) {
                        if let Some(slot) = full.get_mut(*p) {
                            *slot = v.clone();
                        }
                    }
                    t.rows.push(full);
                }
                let tname = t.name.clone();
                Some(self.commit(next, &tname).unwrap_or(done))
            }
            TableOp::Select {
                name,
                columns,
                limit,
            } => {
                let table = self.state.tables.get(self.find(name)?)?;
                let picks: Vec<usize> = match columns {
                    None => (0..table.columns.len()).collect(),
                    Some(cols) => {
                        let mut p = Vec::new();
                        for c in cols {
                            let c = self.cut(c);
                            p.push(table.columns.iter().position(|x| x.name == c)?);
                        }
                        p
                    }
                };
                let out_cols = picks
                    .iter()
                    .filter_map(|i| {
                        let c = table.columns.get(*i)?;
                        Some(OutColumn {
                            name: c.name.clone(),
                            table_oid: table.oid,
                            attnum: i16::try_from(i.saturating_add(1)).unwrap_or(i16::MAX),
                            ty: TypeSpec {
                                oid: c.oid,
                                size: c.size,
                            },
                        })
                    })
                    .collect();
                let take = limit.unwrap_or(usize::MAX);
                let rows: Vec<Vec<Option<String>>> = table
                    .rows
                    .iter()
                    .take(take)
                    .map(|r| picks.iter().map(|i| r.get(*i).cloned().flatten()).collect())
                    .collect();
                let tag = rows_tag(&spec.tags.select, rows.len());
                Some(TableAnswer::Done {
                    notices: Vec::new(),
                    rows: Some((out_cols, rows)),
                    tag,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use rsh_proto_postgres::sqltok::{Dialect, tokenize};

    use super::*;
    use crate::services::postgres::descriptor::{TableErrors, TableTags};

    fn spec() -> Arc<ActorStateSpec> {
        let mut types = BTreeMap::new();
        types.insert("text".to_owned(), TypeSpec { oid: 25, size: -1 });
        types.insert("integer".to_owned(), TypeSpec { oid: 23, size: 4 });
        types.insert(
            "character varying".to_owned(),
            TypeSpec {
                oid: 1043,
                size: -1,
            },
        );
        Arc::new(ActorStateSpec {
            ttl_secs: 60,
            first_table_oid: 16_400,
            max_tables: 2,
            max_columns: 4,
            max_rows: 3,
            max_bytes: 2048,
            types,
            tags: TableTags {
                create: "CREATE TABLE".into(),
                drop: "DROP TABLE".into(),
                insert: "INSERT 0 {rows}".into(),
                select: "SELECT {rows}".into(),
            },
            errors: TableErrors {
                exists: "dup".into(),
                unknown_type: "notype".into(),
                full: "full".into(),
            },
            exists_notice: NoticeSpec {
                fields: vec![("M".into(), "exists {name}".into())],
            },
            drop_missing_notice: NoticeSpec {
                fields: vec![("M".into(), "missing {name}".into())],
            },
        })
    }

    fn op(sql: &str) -> Option<TableOp> {
        let t = tokenize(sql.as_bytes(), &Dialect::POSTGRES, 1000);
        parse(&t.tokens)
    }

    fn run(t: &mut ActorTables, sql: &str) -> Option<TableAnswer> {
        let o = op(sql)?;
        t.answer(&o, true)
    }

    fn tag(a: Option<TableAnswer>) -> String {
        match a {
            Some(TableAnswer::Done { tag, .. }) => tag,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn recognises_the_fixed_shapes_only() {
        assert!(matches!(
            op("CREATE TABLE public.cmd_exec(cmd_output text);"),
            Some(TableOp::Create { ref name, .. }) if name == "cmd_exec"
        ));
        assert!(matches!(
            op("create temp table if not exists \"T\" (a character varying(20) not null, primary key (a))"),
            Some(TableOp::Create { ref name, if_not_exists: true, ref columns })
                if name == "T" && columns == &vec![("a".to_owned(), "character varying".to_owned())]
        ));
        assert!(op("create table t as select 1").is_none());
        assert!(op("create table t (a text) inherits (u)").is_none());
        assert!(matches!(
            op("DROP TABLE IF EXISTS a, b CASCADE"),
            Some(TableOp::Drop { ref names, if_exists: true }) if names.len() == 2
        ));
        assert!(matches!(
            op("insert into t (b, a) values ('x', -1), (null, 2)"),
            Some(TableOp::Insert { ref rows, .. }) if rows.len() == 2
        ));
        assert!(op("insert into t values (now())").is_none());
        assert!(op("insert into t select * from u").is_none());
        assert!(matches!(
            op("select * from t limit 5"),
            Some(TableOp::Select {
                limit: Some(5),
                columns: None,
                ..
            })
        ));
        assert!(op("select * from t where a = 1").is_none());
        assert!(op("select version()").is_none());
        assert!(op("").is_none());
    }

    #[test]
    fn lifecycle_of_an_actor_table() {
        let mut t = ActorTables::new(spec(), 63, None);
        assert_eq!(
            tag(run(&mut t, "drop table if exists cmd_exec")),
            "DROP TABLE"
        );
        assert_eq!(
            tag(run(&mut t, "create table cmd_exec(cmd_output text)")),
            "CREATE TABLE"
        );
        assert!(t.dirty());
        assert_eq!(
            run(&mut t, "create table cmd_exec(x text)"),
            Some(TableAnswer::Error {
                key: "dup".into(),
                name: "cmd_exec".into()
            })
        );
        assert_eq!(
            tag(run(&mut t, "insert into cmd_exec values ('uid=0(root)')")),
            "INSERT 0 1"
        );
        match run(&mut t, "SELECT * FROM cmd_exec") {
            Some(TableAnswer::Done {
                rows: Some((cols, rows)),
                tag,
                ..
            }) => {
                assert_eq!(tag, "SELECT 1");
                assert_eq!(cols[0].table_oid, 16_400);
                assert_eq!(cols[0].ty.oid, 25);
                assert_eq!(rows, vec![vec![Some("uid=0(root)".to_owned())]]);
            }
            other => panic!("{other:?}"),
        }
        // Not ours: unknown tables go to the dialect.
        assert!(run(&mut t, "select * from users").is_none());
        assert!(run(&mut t, "drop table users").is_none());
        assert_eq!(tag(run(&mut t, "drop table cmd_exec")), "DROP TABLE");
        assert!(run(&mut t, "select * from cmd_exec").is_none());
    }

    #[test]
    fn bounds_hold() {
        let mut t = ActorTables::new(spec(), 63, None);
        assert_eq!(
            run(&mut t, "create table a (x blob)"),
            Some(TableAnswer::Error {
                key: "notype".into(),
                name: "blob".into()
            })
        );
        assert_eq!(tag(run(&mut t, "create table a (x text)")), "CREATE TABLE");
        assert_eq!(tag(run(&mut t, "create table b (x text)")), "CREATE TABLE");
        assert!(matches!(
            run(&mut t, "create table c (x text)"),
            Some(TableAnswer::Error { ref key, .. }) if key == "full"
        ));
        for _ in 0..5 {
            run(&mut t, "insert into a values ('r')");
        }
        assert_eq!(t.tables()[0].rows.len(), 3, "rows beyond the limit dropped");
        let big = format!("insert into b values ('{}')", "x".repeat(4096));
        assert!(matches!(
            run(&mut t, &big),
            Some(TableAnswer::Error { ref key, .. }) if key == "full"
        ));
        assert!(serde_json::to_vec(&t.to_value()).unwrap_or_default().len() <= 2048);
    }

    #[test]
    fn describe_changes_nothing_and_state_round_trips() {
        let mut t = ActorTables::new(spec(), 3, None);
        let o = op("create table abcdef (x text)").unwrap_or_else(|| panic!("op"));
        assert!(t.answer(&o, false).is_some());
        assert!(t.tables().is_empty() && !t.dirty());
        t.answer(&o, true);
        assert_eq!(t.tables()[0].name, "abc", "names cut like identifiers");
        let again = ActorTables::new(spec(), 3, Some(t.to_value()));
        assert_eq!(again.tables(), t.tables());
        let junk = ActorTables::new(spec(), 3, Some(serde_json::json!({"tables": 7})));
        assert!(junk.tables().is_empty());
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_statements_never_panic(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
            let toks = tokenize(&bytes, &Dialect::POSTGRES, 256);
            let mut t = ActorTables::new(spec(), 63, None);
            if let Some(o) = parse(&toks.tokens) {
                let _ = t.answer(&o, true);
            }
            proptest::prop_assert!(t.tables().len() <= 2);
        }

        #[test]
        fn shaped_statements_never_panic(
            head in proptest::sample::select(vec!["create table ", "drop table ", "insert into t values ", "select * from ", "select a, from "]),
            tail in "[a-z(), '0-9-]{0,64}",
        ) {
            let sql = format!("{head}{tail}");
            let toks = tokenize(sql.as_bytes(), &Dialect::POSTGRES, 256);
            let mut t = ActorTables::new(spec(), 63, None);
            run(&mut t, "create table t (a text, b integer)");
            if let Some(o) = parse(&toks.tokens) {
                let _ = t.answer(&o, true);
            }
        }
    }
}
