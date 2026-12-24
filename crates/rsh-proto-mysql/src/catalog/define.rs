//! The definitions `CREATE TABLE`, `ALTER TABLE … ADD` and `CREATE DATABASE` are given: names,
//! types, defaults, keys and options. A closed set of forms is read; the refusals captured from
//! the reference are answered with its errors, and another form is a miss. The checks are the
//! ones written here, not all of the reference's: the crate's README lists known differences.
//!
//! The reference looks at a definition twice. While it reads the statement it refuses what no
//! table could have (a type's width, an unknown character set or engine, `AUTO_INCREMENT` on a
//! string); only a table that is to be made is then checked for its names, defaults and keys.

use super::state::{MAX_COLUMNS, Note, NoteLevel, SessionColumn};
use super::value::{self, Conversion, Literal};
use super::{Cursor, Cx, Handled, list};
use crate::responder::{Cell, Effect};
use crate::sqltok::{Token, TokenKind};
use crate::tables::rows_of;

/// Keys a definition is read with; one with more is a miss.
const MAX_KEYS: usize = 64;
/// Column types this module reads in a definition but cannot store a value in: a table that
/// has one is not made (a miss).
const NOT_STORED: &[&str] = &["enum", "time", "year", "json", "bit"];

pub(crate) type Stop = Box<Handled>;

fn miss() -> Stop {
    Box::new(Handled::Miss)
}

fn refuse(cx: &Cx<'_>, key: &str, vars: &[(&str, &str)]) -> Stop {
    Box::new(cx.fail(key, vars))
}

fn syntax(cx: &Cx<'_>, t: Option<&Token>) -> Stop {
    match t {
        Some(t) => Box::new(cx.syntax_at(t)),
        None => miss(),
    }
}

fn warn(cx: &Cx<'_>, out: &mut Vec<Note>, key: &str, vars: &[(&str, &str)]) {
    if out.len() < super::state::MAX_NOTES {
        out.extend(cx.note(NoteLevel::Warning, key, vars));
    }
}

/// The values of a recorded listing (`charsets`, `collations`, `engines`).
fn listing(cx: &Cx<'_>, id: &str) -> Result<Vec<Vec<String>>, Stop> {
    let t = cx.recorded.table_by_id(id, cx.req).ok_or_else(miss)?;
    Ok(rows_of(t, cx.req, cx.recorded.max_rows)
        .into_iter()
        .map(|r| {
            r.into_iter()
                .map(|c| match c {
                    Cell::Null => String::new(),
                    Cell::Value(v) => String::from_utf8_lossy(&v).into_owned(),
                })
                .collect()
        })
        .collect())
}

/// A character set or collation name as written.
fn name_value(cur: &mut Cursor<'_>) -> Result<String, Stop> {
    let t = cur.advance().ok_or_else(miss)?;
    match t.kind {
        TokenKind::Word | TokenKind::QuotedIdent | TokenKind::String => {
            let raw = cur.req.statement.raw.get(t.span.clone());
            Ok(match t.kind {
                TokenKind::Word => raw.unwrap_or(&t.value).to_owned(),
                _ => t.value.clone(),
            })
        }
        _ => Err(miss()),
    }
}

/// A character set: its name as the server has it and the bytes its longest character takes.
pub(crate) fn charset(cx: &Cx<'_>, written: &str) -> Result<(String, u64), Stop> {
    let mut name = written.to_ascii_lowercase();
    if name == "utf8" {
        name = "utf8mb3".into();
    }
    let found = listing(cx, "charsets")?
        .into_iter()
        .find(|r| r.first() == Some(&name));
    match found {
        Some(r) => {
            let width = r.get(3).and_then(|w| w.parse().ok()).ok_or_else(miss)?;
            Ok((name, width))
        }
        None => Err(refuse(cx, "unknown_charset", &[("name", written)])),
    }
}

/// A collation and the character set it belongs to.
fn collation(cx: &Cx<'_>, written: &str) -> Result<(String, String), Stop> {
    let lower = written.to_ascii_lowercase();
    let name = match lower.strip_prefix("utf8_") {
        Some(rest) => format!("utf8mb3_{rest}"),
        None => lower,
    };
    listing(cx, "collations")?
        .into_iter()
        .find(|r| r.first() == Some(&name))
        .and_then(|r| Some((name.clone(), r.get(1)?.clone())))
        .ok_or_else(|| refuse(cx, "unknown_collation", &[("name", written)]))
}

/// The character set and collation a definition names, checked against each other, and the
/// warnings naming them gives.
#[derive(Default)]
pub(crate) struct Text {
    charset: Option<(String, u64)>,
    collate: Option<String>,
}

impl Text {
    fn is_default(&self) -> bool {
        self.charset.as_ref().is_none_or(|(c, _)| c == "utf8mb4")
            && self
                .collate
                .as_deref()
                .is_none_or(|c| c == "utf8mb4_0900_ai_ci")
    }

    fn width(&self) -> u64 {
        self.charset.as_ref().map_or(4, |(_, w)| *w)
    }

    fn set_charset(
        &mut self,
        cx: &Cx<'_>,
        written: &str,
        notes: &mut Vec<Note>,
    ) -> Result<(), Stop> {
        let (name, width) = charset(cx, written)?;
        if written.eq_ignore_ascii_case("utf8") {
            warn(cx, notes, "utf8_alias", &[]);
        } else if name == "utf8mb3" {
            warn(cx, notes, "utf8mb3_deprecated", &[]);
        }
        if let Some(c) = &self.collate {
            let (_, of) = collation(cx, c)?;
            if of != name {
                return Err(refuse(
                    cx,
                    "collation_mismatch",
                    &[("collation", c), ("charset", &name)],
                ));
            }
        }
        self.charset = Some((name, width));
        Ok(())
    }

    fn set_collation(
        &mut self,
        cx: &Cx<'_>,
        written: &str,
        notes: &mut Vec<Note>,
    ) -> Result<(), Stop> {
        let (name, of) = collation(cx, written)?;
        if let Some((c, _)) = &self.charset {
            if *c != of {
                return Err(refuse(
                    cx,
                    "collation_mismatch",
                    &[("collation", &name), ("charset", c)],
                ));
            }
        } else {
            self.charset = Some(charset(cx, &of)?);
        }
        if of == "utf8mb3" {
            warn(cx, notes, "utf8mb3_collation", &[("collation", &name)]);
        }
        self.collate = Some(name);
        Ok(())
    }
}

/// A declared column, as read.
struct Column {
    name: String,
    base: String,
    args: Vec<u64>,
    values: Vec<String>,
    unsigned: bool,
    nullable: Option<bool>,
    /// `NULL` was written, whatever else was.
    said_null: bool,
    /// Written `BOOL` or `BOOLEAN`.
    boolean: bool,
    primary: bool,
    unique: bool,
    auto: bool,
    default: Option<Literal>,
    text: Text,
    /// Characters of its comment.
    comment: Option<usize>,
    /// Which item of the column list it is.
    item: usize,
}

/// A key of the definition.
struct Key {
    primary: bool,
    unique: bool,
    name: Option<String>,
    parts: Vec<String>,
    /// Which item of the column list it is.
    item: usize,
}

/// What the column list of a definition says, after the first look at it.
pub(crate) struct Body {
    columns: Vec<Column>,
    keys: Vec<Key>,
    pub(crate) notes: Vec<Note>,
}

/// What the table may be made of.
pub(crate) struct Checked {
    pub(crate) columns: Vec<SessionColumn>,
    /// Nothing was said that the columns do not keep.
    pub(crate) renderable: bool,
    pub(crate) notes: Vec<Note>,
}

/// The table options.
pub(crate) struct Options {
    pub(crate) next_auto: u64,
    /// Nothing but the server's own defaults was said.
    pub(crate) plain: bool,
    pub(crate) notes: Vec<Note>,
    /// Characters of the table's comment.
    pub(crate) comment: usize,
    text: Text,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            next_auto: 1,
            plain: true,
            notes: Vec::new(),
            comment: 0,
            text: Text::default(),
        }
    }
}

/// Words that begin an index definition rather than a column's.
const INDEX_WORDS: &[&str] = &[
    "primary",
    "unique",
    "key",
    "index",
    "fulltext",
    "spatial",
    "constraint",
    "foreign",
    "check",
];

/// An identifier of any length; a reserved word unquoted is a syntax error at it.
pub(crate) fn identifier<'a>(
    cx: &Cx<'_>,
    cur: &mut Cursor<'a>,
) -> Result<(String, &'a Token), Stop> {
    let t = cur.peek().ok_or_else(miss)?;
    let name = match t.kind {
        TokenKind::Word if cx.is_reserved(&t.value) => return Err(syntax(cx, Some(t))),
        TokenKind::Word => cx
            .req
            .statement
            .raw
            .get(t.span.clone())
            .ok_or_else(miss)?
            .to_owned(),
        TokenKind::QuotedIdent => t.value.clone(),
        _ => return Err(miss()),
    };
    cur.advance();
    Ok((name, t))
}

/// What kind of thing a name names.
#[derive(Clone, Copy)]
pub(crate) enum Named {
    Database,
    Table,
    Column,
}

/// Refuses a name no database, table or column may have.
pub(crate) fn check_name(cx: &Cx<'_>, name: &str, kind: Named) -> Result<(), Stop> {
    let key = match kind {
        Named::Database => "bad_database_name",
        Named::Table => "bad_table_name",
        Named::Column => "bad_column_name",
    };
    if name.is_empty() || name.ends_with(' ') || name.contains('\0') {
        return Err(refuse(cx, key, &[("name", name)]));
    }
    if name.chars().count() > cx.spec.limits.name_characters {
        return Err(refuse(cx, "name_too_long", &[("name", name)]));
    }
    Ok(())
}

/// The number a token is, as far as widths go.
fn width(t: &Token) -> Option<u64> {
    (t.kind == TokenKind::Number && t.value.bytes().all(|b| b.is_ascii_digit()))
        .then(|| t.value.parse().unwrap_or(u64::MAX))
}

/// Reads the column list of `CREATE TABLE`, making the checks of the first look.
pub(crate) fn body(cx: &Cx<'_>, inner: &[Token]) -> Result<Body, Stop> {
    let mut out = Body {
        columns: Vec::new(),
        keys: Vec::new(),
        notes: Vec::new(),
    };
    for (n, item) in list(inner).into_iter().enumerate() {
        let mut cur = cx.cursor().over(item);
        let index = cur
            .peek()
            .is_some_and(|t| t.kind == TokenKind::Word && INDEX_WORDS.contains(&t.value.as_str()));
        if index {
            let mut k = key(cx, &mut cur)?;
            k.item = n;
            out.keys.push(k);
            if out.keys.len() > MAX_KEYS {
                return Err(miss());
            }
            continue;
        }
        let mut c = column(cx, item, &mut out.notes)?;
        c.item = n;
        out.columns.push(c);
        if out.columns.len() > MAX_COLUMNS {
            return Err(miss());
        }
    }
    Ok(out)
}

/// `PRIMARY KEY (…)`, `UNIQUE [KEY] [name] (…)`, `KEY|INDEX [name] (…)`. Foreign keys and
/// checks are not handled.
fn key(cx: &Cx<'_>, cur: &mut Cursor<'_>) -> Result<Key, Stop> {
    let primary = cur.words(&["primary", "key"]);
    let unique = !primary && cur.word("unique");
    let plain = !primary && cur.any(&["key", "index"]);
    if !(primary || unique || plain) {
        return Err(miss());
    }
    let mut name = None;
    if !primary && !cur.peek().is_some_and(|t| t.is_punct("(")) {
        // `key int`: the reference reads the word after `KEY` as the name and wants `(`.
        let (n, _) = identifier(cx, cur)?;
        name = Some(n);
    }
    let Some(names) = cur.group() else {
        return Err(syntax(cx, cur.peek()));
    };
    let mut parts = Vec::new();
    for part in list(names) {
        let mut c = cur.over(part);
        let (n, _) = identifier(cx, &mut c)?;
        if !c.any(&["asc"]) && !c.done() {
            return Err(miss());
        }
        parts.push(n);
        if parts.len() > 16 {
            return Err(miss());
        }
    }
    if parts.is_empty() || !cur.done() {
        return Err(miss());
    }
    Ok(Key {
        primary,
        unique,
        name,
        parts,
        item: 0,
    })
}

/// One column definition: the name, the type and what follows it.
fn column(cx: &Cx<'_>, item: &[Token], notes: &mut Vec<Note>) -> Result<Column, Stop> {
    let mut cur = cx.cursor().over(item);
    // A reserved word as a column name is refused at it, `select`, `key` and `index` at the
    // word after them.
    if let Some(t) = cur.peek()
        && t.kind == TokenKind::Word
        && cx.is_reserved(&t.value)
    {
        let at = match t.value.as_str() {
            "select" => cur.peek_at(1),
            _ => Some(t),
        };
        return Err(syntax(cx, at));
    }
    let (name, _) = identifier(cx, &mut cur)?;
    let type_token = cur.advance().ok_or_else(miss)?;
    if type_token.kind != TokenKind::Word {
        return Err(miss());
    }
    let mut c = Column {
        name,
        base: String::new(),
        args: Vec::new(),
        values: Vec::new(),
        unsigned: false,
        nullable: None,
        said_null: false,
        boolean: false,
        primary: false,
        unique: false,
        auto: false,
        default: None,
        text: Text::default(),
        comment: None,
        item: 0,
    };
    let base = match type_token.value.as_str() {
        "integer" => "int",
        "numeric" | "fixed" | "dec" => "decimal",
        "real" => "double",
        "bool" | "boolean" => {
            c.boolean = true;
            c.args.push(1);
            "tinyint"
        }
        "serial" => {
            c.unsigned = true;
            c.nullable = Some(false);
            c.auto = true;
            c.unique = true;
            "bigint"
        }
        b @ ("tinyint" | "smallint" | "mediumint" | "int" | "bigint" | "decimal" | "float"
        | "double" | "varchar" | "char" | "tinytext" | "text" | "mediumtext" | "longtext"
        | "tinyblob" | "blob" | "mediumblob" | "longblob" | "datetime" | "timestamp"
        | "date" | "time" | "year" | "json" | "bit" | "binary" | "varbinary" | "enum") => b,
        _ => return Err(miss()),
    };
    c.base = base.to_owned();
    if c.base == "double" {
        cur.word("precision");
    }
    if let Some(inner) = cur.group() {
        for part in list(inner) {
            match part {
                [n] if c.base != "enum" => c.args.push(width(n).ok_or_else(miss)?),
                [s] if c.base == "enum" && s.kind == TokenKind::String => {
                    c.values.push(s.value.clone());
                }
                _ => return Err(miss()),
            }
        }
    }
    let integer = matches!(
        c.base.as_str(),
        "tinyint" | "smallint" | "mediumint" | "int" | "bigint"
    );
    let numeric = integer || matches!(c.base.as_str(), "decimal" | "float" | "double");
    let string = matches!(
        c.base.as_str(),
        "varchar" | "char" | "tinytext" | "text" | "mediumtext" | "longtext" | "enum"
    );
    loop {
        let at = cur.peek();
        if cur.word("unsigned") {
            if !numeric {
                return Err(syntax(cx, at));
            }
            c.unsigned = true;
        } else if numeric && cur.word("signed") {
        } else {
            break;
        }
    }
    type_checks(cx, &mut c, notes)?;
    while !cur.done() {
        let at = cur.peek();
        if cur.words(&["not", "null"]) {
            c.nullable = Some(false);
        } else if cur.word("null") {
            c.nullable = Some(true);
            c.said_null = true;
        } else if cur.word("auto_increment") {
            if !integer {
                return Err(refuse(cx, "column_specifier", &[("column", &c.name)]));
            }
            c.auto = true;
            // It says `NOT NULL` where it stands; a later `NULL` takes that back.
            c.nullable = Some(false);
        } else if cur.words(&["primary", "key"]) || cur.word("key") {
            c.primary = true;
        } else if cur.word("unique") {
            cur.word("key");
            c.unique = true;
        } else if cur.word("comment") {
            let text = cur.advance().ok_or_else(miss)?;
            if text.kind != TokenKind::String {
                return Err(syntax(cx, Some(text)));
            }
            c.comment = Some(text.value.chars().count());
        } else if cur.word("collate") {
            let v = name_value(&mut cur)?;
            c.text.set_collation(cx, &v, notes)?;
        } else if cur.words(&["character", "set"]) || cur.word("charset") {
            if !string {
                return Err(syntax(cx, at));
            }
            let v = name_value(&mut cur)?;
            c.text.set_charset(cx, &v, notes)?;
        } else if cur.word("default") {
            let v = value::literal(&mut cur).ok_or_else(miss)?;
            let large = matches!(
                c.base.as_str(),
                "tinytext"
                    | "text"
                    | "mediumtext"
                    | "longtext"
                    | "tinyblob"
                    | "blob"
                    | "mediumblob"
                    | "longblob"
                    | "json"
            );
            if large && !matches!(v, Literal::Null) {
                return Err(refuse(cx, "blob_default", &[("column", &c.name)]));
            }
            c.default = Some(v);
        } else {
            return Err(miss());
        }
    }
    Ok(c)
}

/// The checks a type's arguments get while the statement is read.
fn type_checks(cx: &Cx<'_>, c: &mut Column, notes: &mut Vec<Note>) -> Result<(), Stop> {
    let name = c.name.clone();
    let limits = &cx.spec.limits;
    let out_of_range = |max: u64| {
        let max = max.to_string();
        refuse(
            cx,
            "width_out_of_range",
            &[("column", &name), ("max", &max)],
        )
    };
    let too_long = |max: u64| {
        let max = max.to_string();
        refuse(cx, "column_too_long", &[("column", &name), ("max", &max)])
    };
    let too_big = |key: &str, value: u64, max: u64| {
        let (value, max) = (value.to_string(), max.to_string());
        refuse(
            cx,
            key,
            &[("value", &value), ("column", &name), ("max", &max)],
        )
    };
    let first = c.args.first().copied();
    if c.args.len() > 2 {
        return Err(miss());
    }
    match c.base.as_str() {
        "tinyint" | "smallint" | "mediumint" | "int" | "bigint" => {
            if c.args.len() > 1 {
                return Err(miss());
            }
            if let Some(w) = first {
                if w > limits.display_width {
                    return Err(out_of_range(limits.display_width));
                }
                // `tinyint(1)` is kept as written, any other width dropped; the server warns
                // of every width that was written, `BOOL` having none.
                let kept = c.base == "tinyint" && w == 1 && !c.unsigned;
                if !c.boolean {
                    warn(cx, notes, "display_width", &[]);
                }
                if !kept {
                    c.args.clear();
                }
            }
        }
        "decimal" => {
            let precision = first.unwrap_or(10);
            let scale = c.args.get(1).copied().unwrap_or(0);
            if precision > limits.decimal_precision {
                return Err(too_big(
                    "precision_too_big",
                    precision,
                    limits.decimal_precision,
                ));
            }
            if scale > limits.decimal_scale {
                return Err(too_big("scale_too_big", scale, limits.decimal_scale));
            }
            let precision = if precision == 0 { 10 } else { precision };
            if scale > precision {
                return Err(refuse(cx, "scale_above_precision", &[("column", &name)]));
            }
            c.args = vec![precision, scale];
            if c.unsigned {
                warn(cx, notes, "unsigned_deprecated", &[]);
            }
        }
        "float" | "double" => {
            // `float(p)` chooses between the two; the two-argument forms are not handled.
            if let Some(p) = first {
                if c.base != "float" || c.args.len() != 1 || p > 53 {
                    return Err(miss());
                }
                if p > 24 {
                    c.base = "double".into();
                }
                c.args.clear();
            }
            if c.unsigned {
                warn(cx, notes, "unsigned_deprecated", &[]);
            }
        }
        "char" | "binary" => {
            if c.args.len() > 1 {
                return Err(miss());
            }
            if first.is_some_and(|w| w > limits.char_length) {
                return Err(too_long(limits.char_length));
            }
            if c.args.is_empty() {
                c.args.push(1);
            }
        }
        "varchar" | "varbinary" => {
            if c.args.len() != 1 {
                return Err(miss());
            }
        }
        "bit" => {
            if c.args.len() > 1 || first == Some(0) {
                return Err(miss());
            }
            if first.is_some_and(|w| w > limits.bit_width) {
                return Err(out_of_range(limits.bit_width));
            }
            if c.args.is_empty() {
                c.args.push(1);
            }
        }
        "datetime" | "timestamp" | "time" => match first {
            Some(f) if f > limits.fraction_digits => {
                return Err(too_big("precision_too_big", f, limits.fraction_digits));
            }
            // Fractions of a second are not kept.
            Some(0) if c.args.len() == 1 => c.args.clear(),
            Some(_) => return Err(miss()),
            None => {}
        },
        "enum" => {
            if c.values.is_empty() || c.values.len() > 256 {
                return Err(miss());
            }
        }
        _ if !c.args.is_empty() => return Err(miss()),
        _ => {}
    }
    Ok(())
}

/// The column's type as `SHOW COLUMNS` writes it.
fn type_text(c: &Column) -> String {
    let mut out = c.base.clone();
    if c.base == "enum" {
        let values: Vec<String> = c
            .values
            .iter()
            .map(|v| format!("'{}'", v.replace('\'', "''")))
            .collect();
        out = format!("enum({})", values.join(","));
    } else if !c.args.is_empty() {
        let args: Vec<String> = c.args.iter().map(u64::to_string).collect();
        out = format!("{out}({})", args.join(","));
    }
    if c.unsigned {
        out.push_str(" unsigned");
    }
    out
}

/// The bytes a column of this type takes in a row, `BLOB`s by their pointer.
fn row_bytes(c: &Column, width: u64) -> u64 {
    let first = c.args.first().copied().unwrap_or(1);
    let prefixed = |n: u64| n.saturating_add(if n < 256 { 1 } else { 2 });
    match c.base.as_str() {
        "tinyint" | "year" => 1,
        "smallint" => 2,
        "mediumint" | "date" | "time" => 3,
        "int" | "float" | "timestamp" => 4,
        "datetime" => 5,
        "bigint" | "double" => 8,
        "decimal" => first / 2 + 1,
        "bit" => first.div_ceil(8),
        "char" => first.saturating_mul(width),
        "binary" => first,
        "varchar" => prefixed(first.saturating_mul(width)),
        "varbinary" => prefixed(first),
        _ => 12,
    }
}

/// A default the type cannot hold: the refusal, after the conditions met before it. `cause`
/// is what the type itself said of the value (error key, type word and the value).
fn invalid_default(
    cx: &Cx<'_>,
    c: &Column,
    notes: &[Note],
    cause: Option<(&str, &str, &str)>,
) -> Stop {
    let mut result = cx.error("invalid_default", &[("column", &c.name)]);
    let mut conditions = notes.to_vec();
    if let Some((key, kind, value)) = cause {
        conditions.extend(cx.note(
            NoteLevel::Error,
            key,
            &[
                ("column", &c.name),
                ("row", "1"),
                ("type", kind),
                ("value", value),
            ],
        ));
    }
    if !conditions.is_empty() {
        result.warnings = u16::try_from(conditions.len().saturating_add(1)).unwrap_or(u16::MAX);
        result.effects.push(Effect::Notes(conditions));
    }
    Box::new(Handled::one(result))
}

/// `[-]H:MM[:SS]` as the server keeps it. `Some(None)`: a time it refuses; `None`: a form
/// this module does not read.
fn time_text(text: &str) -> Option<Option<String>> {
    // Nothing of a time in it.
    if !text.bytes().any(|b| b.is_ascii_digit()) {
        return Some(None);
    }
    let (sign, rest) = text.strip_prefix('-').map_or(("", text), |r| ("-", r));
    let parts: Vec<&str> = rest.split(':').collect();
    let digits = |p: &&str, max: usize| {
        (!p.is_empty() && p.len() <= max && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse::<u32>().ok())
            .flatten()
    };
    let (h, m, s) = match parts.as_slice() {
        [h, m] => (digits(h, 3)?, digits(m, 2)?, 0),
        [h, m, s] => (digits(h, 3)?, digits(m, 2)?, digits(s, 2)?),
        _ => return None,
    };
    let held = m <= 59 && s <= 59 && (h < 838 || h == 838 && (m, s) <= (59, 59));
    Some(held.then(|| format!("{sign}{h:02}:{m:02}:{s:02}")))
}

/// What `DEFAULT` gives a column of this type, as `SHOW COLUMNS` writes it; an error when the
/// type cannot hold it.
fn default_text(
    cx: &Cx<'_>,
    c: &Column,
    v: &Literal,
    notes: &mut Vec<Note>,
) -> Result<Option<String>, Stop> {
    let not_null = c.nullable == Some(false) || c.primary;
    if c.auto {
        return Err(invalid_default(cx, c, notes, None));
    }
    if matches!(v, Literal::Null) {
        return if not_null {
            Err(invalid_default(cx, c, notes, None))
        } else {
            Ok(None)
        };
    }
    let temporal = matches!(c.base.as_str(), "datetime" | "timestamp");
    if matches!(v, Literal::Now) {
        return if temporal {
            Ok(Some("CURRENT_TIMESTAMP".into()))
        } else {
            Err(invalid_default(cx, c, notes, None))
        };
    }
    let (text, number) = match v {
        Literal::Text(t) => (t.clone(), false),
        Literal::Number(n) => (n.clone(), true),
        _ => return Err(miss()),
    };
    let refused = |key: &str, kind: &str| invalid_default(cx, c, notes, Some((key, kind, &text)));
    match c.base.as_str() {
        "tinyint" | "smallint" | "mediumint" | "int" | "bigint" | "decimal" => {
            let trimmed = text.trim();
            // A fraction is rounded into an integer column.
            let rounded = match trimmed.parse::<f64>() {
                Ok(f) if c.base != "decimal" && trimmed.contains('.') && f.abs() < 1e15 => {
                    format!("{:.0}", f.round())
                }
                _ => trimmed.to_owned(),
            };
            let column = SessionColumn {
                name: c.name.clone(),
                ty: type_text(c),
                nullable: true,
                primary: false,
                multiple: false,
                unique: false,
                default: None,
                auto_increment: false,
            };
            let literal = if number && c.base != "decimal" {
                Literal::Number(rounded)
            } else {
                Literal::Text(rounded)
            };
            match value::convert(cx, &column, &literal) {
                Conversion::Value(v) => Ok(Some(String::from_utf8_lossy(&v).into_owned())),
                Conversion::Refused(key, kind, _) => Err(refused(key, kind)),
                _ => Err(miss()),
            }
        }
        "float" | "double" => {
            let Ok(f) = text.trim().parse::<f64>() else {
                return Err(refused("data_truncated", "double"));
            };
            if !f.is_finite() || f.abs() >= 1e6 || (f != 0.0 && f.abs() < 1e-3) {
                return Err(miss());
            }
            if c.unsigned && f < 0.0 {
                return Err(refused("out_of_range", "double"));
            }
            Ok(Some(value::float_text(&c.base, f)))
        }
        "char" | "varchar" => {
            let max = c.args.first().copied().unwrap_or(1) as usize;
            let mut out = text.clone();
            if c.base == "char" {
                out.truncate(out.trim_end_matches(' ').len());
            }
            if out.chars().count() <= max {
                return Ok(Some(out));
            }
            if !out.chars().skip(max).all(|ch| ch == ' ') {
                return Err(refused("data_too_long", "string"));
            }
            warn(cx, notes, "truncated", &[("column", &c.name), ("row", "1")]);
            Ok(Some(out.chars().take(max).collect()))
        }
        "enum" => {
            if number {
                return Err(miss());
            }
            c.values
                .iter()
                .find(|x| x.eq_ignore_ascii_case(text.trim_end()))
                .map(|x| Some(x.clone()))
                .ok_or_else(|| invalid_default(cx, c, notes, None))
        }
        "datetime" | "timestamp" | "date" => {
            if number || text.contains('.') {
                return Err(miss());
            }
            let word = if c.base == "date" { "date" } else { "datetime" };
            let Some(t) = value::parse_datetime(&text) else {
                return Err(refused("incorrect_datetime", word));
            };
            if c.base == "timestamp" && !value::timestamp_holds(cx, t) {
                return Err(refused("incorrect_datetime", word));
            }
            let [y, mo, d, h, mi, s] = t;
            if c.base != "date" {
                return Ok(Some(format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}")));
            }
            if [h, mi, s] != [0; 3] && notes.len() < super::state::MAX_NOTES {
                notes.extend(cx.note(
                    NoteLevel::Note,
                    "incorrect_datetime",
                    &[
                        ("column", &c.name),
                        ("row", "1"),
                        ("type", word),
                        ("value", &text),
                    ],
                ));
            }
            Ok(Some(format!("{y:04}-{mo:02}-{d:02}")))
        }
        "time" => match time_text(&text).filter(|_| !number) {
            Some(Some(kept)) => Ok(Some(kept)),
            Some(None) => Err(refused("incorrect_datetime", "time")),
            None => Err(miss()),
        },
        // The value a year is kept as is not worked out: such a table is not made.
        "year" => match text.parse::<i64>() {
            Ok(y) if (0..=99).contains(&y) || (1901..=2155).contains(&y) => Ok(None),
            Ok(_) => Err(refused("out_of_range", "integer")),
            Err(_) => Err(miss()),
        },
        _ => Err(miss()),
    }
}

/// The second look at a column list, for a table that is to be made: names, defaults, keys and
/// the size of a row.
pub(crate) fn check(cx: &Cx<'_>, body: Body, options: &Options) -> Result<Checked, Stop> {
    let Body {
        mut columns,
        keys,
        mut notes,
    } = body;
    if columns.is_empty() {
        return Err(miss());
    }
    let mut renderable = options.plain;
    let same = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
    for (i, c) in columns.iter().enumerate() {
        check_name(cx, &c.name, Named::Column)?;
        let comment_limit = cx.spec.limits.column_comment;
        if c.comment.is_some_and(|n| n > comment_limit) {
            let max = comment_limit.to_string();
            return Err(refuse(
                cx,
                "column_comment_too_long",
                &[("column", &c.name), ("max", &max)],
            ));
        }
        if columns.iter().take(i).any(|o| same(&o.name, &c.name)) {
            return Err(refuse(cx, "duplicate_column", &[("column", &c.name)]));
        }
        for (n, v) in c.values.iter().enumerate() {
            if c.values.iter().take(n).any(|o| same(o, v)) {
                return Err(refuse(
                    cx,
                    "duplicate_value",
                    &[("column", &c.name), ("value", v), ("type", "ENUM")],
                ));
            }
        }
    }
    let widest = |c: &Column| {
        if c.text.charset.is_some() {
            c.text.width()
        } else {
            options.text.width()
        }
    };
    let row_limit = cx.spec.limits.row_bytes;
    for c in &columns {
        let (width, first) = (widest(c), c.args.first().copied().unwrap_or(1));
        let max = match c.base.as_str() {
            "varchar" => row_limit / width.max(1),
            "varbinary" => row_limit,
            _ => continue,
        };
        if first > max {
            return Err(refuse(
                cx,
                "column_too_long",
                &[("column", &c.name), ("max", &max.to_string())],
            ));
        }
    }
    let defaults: Vec<Option<String>> = columns
        .iter()
        .map(|c| match &c.default {
            Some(v) => default_text(cx, c, v, &mut notes),
            None => Ok(None),
        })
        .collect::<Result<_, _>>()?;

    // Said of a column with its own `PRIMARY KEY`, after its default has been looked at.
    if columns.iter().any(|c| c.primary && c.said_null) {
        return Err(refuse(cx, "primary_null", &[]));
    }

    // Keys: the columns' own, then the table's.
    let mut primaries = columns.iter().filter(|c| c.primary).count();
    primaries = primaries.saturating_add(keys.iter().filter(|k| k.primary).count());
    if primaries > 1 {
        return Err(refuse(cx, "multiple_primary", &[]));
    }
    let mut names: Vec<String> = Vec::new();
    for c in columns.iter().filter(|c| c.unique) {
        names.push(c.name.to_ascii_lowercase());
    }
    let mut indexed: Vec<usize> = Vec::new();
    for (i, c) in columns.iter().enumerate() {
        if c.primary || c.unique {
            key_part(cx, c, widest(c))?;
            indexed.push(i);
        }
    }
    let mut marks: Vec<(usize, bool)> = Vec::new();
    // The first column of each key that is not unique.
    let mut multiples: Vec<usize> = Vec::new();
    for k in &keys {
        let mut bytes = 0u64;
        let mut at = Vec::new();
        for (n, part) in k.parts.iter().enumerate() {
            if k.parts.iter().take(n).any(|o| same(o, part)) {
                return Err(refuse(cx, "duplicate_column", &[("column", part)]));
            }
            let Some(i) = columns.iter().position(|c| same(&c.name, part)) else {
                return Err(refuse(cx, "key_column_missing", &[("column", part)]));
            };
            let c = columns.get(i).ok_or_else(miss)?;
            bytes = bytes.saturating_add(key_part(cx, c, widest(c))?);
            if k.primary && c.said_null {
                return Err(refuse(cx, "primary_null", &[]));
            }
            at.push(i);
        }
        if bytes > cx.spec.limits.key_bytes {
            return Err(refuse(cx, "key_too_long", &[]));
        }
        if let Some(name) = &k.name {
            let lower = name.to_ascii_lowercase();
            if names.contains(&lower) {
                return Err(refuse(cx, "duplicate_key_name", &[("name", name)]));
            }
            check_name(cx, name, Named::Column)?;
            names.push(lower);
        } else if k.unique {
            // The server names a second key of a column `name_2`, with a warning.
            let lower = k.parts.first().map(|p| p.to_ascii_lowercase());
            match lower {
                Some(lower) if !names.contains(&lower) => names.push(lower),
                _ => return Err(miss()),
            }
        }
        indexed.extend(at.first().copied());
        // Only a key over one column is kept, under the column's name.
        match (k.primary, k.unique, at.as_slice()) {
            (true, _, _) => marks.extend(at.iter().map(|&i| (i, true))),
            (false, true, [i]) => marks.push((*i, false)),
            (false, true, _) => return Err(miss()),
            (false, false, _) => {
                renderable = false;
                multiples.extend(at.first().copied());
            }
        }
        let own = at
            .first()
            .and_then(|&i| columns.get(i))
            .is_some_and(|c| k.name.as_ref().is_none_or(|n| same(n, &c.name)));
        renderable &= own && at.len() == 1;
    }
    for (i, primary) in marks {
        if let Some(c) = columns.get_mut(i) {
            if primary {
                c.primary = true;
            } else {
                c.unique = true;
            }
        }
    }
    let autos = columns.iter().filter(|c| c.auto).count();
    if autos > 1
        || columns
            .iter()
            .enumerate()
            .any(|(i, c)| c.auto && !indexed.contains(&i))
    {
        return Err(refuse(cx, "auto_key", &[]));
    }
    // A plain index that the column alone leads is all an `AUTO_INCREMENT` column needs, but
    // the session does not keep it.
    if columns.iter().any(|c| c.auto && !c.primary && !c.unique) {
        renderable = false;
    }
    // The unique keys as written, those of columns that take no `NULL` before the others:
    // the order the server keeps them in. This module lists them in column order, so another
    // order is a miss.
    let mut unique: Vec<(bool, usize, usize)> = columns
        .iter()
        .enumerate()
        .filter(|(_, c)| c.unique)
        .map(|(i, c)| {
            let written = keys
                .iter()
                .find(|k| {
                    k.unique && !k.primary && k.parts.first().is_some_and(|p| same(p, &c.name))
                })
                .map_or(c.item, |k| k.item);
            (c.nullable != Some(false) && !c.primary, written, i)
        })
        .collect();
    unique.sort_unstable();
    if !unique.is_sorted_by_key(|&(_, _, i)| i) {
        return Err(miss());
    }
    let nullable = columns
        .iter()
        .filter(|c| c.nullable != Some(false) && !c.primary)
        .count() as u64;
    let size = columns.iter().fold(nullable.div_ceil(8), |sum, c| {
        sum.saturating_add(row_bytes(c, widest(c)))
    });
    if size > row_limit {
        return Err(refuse(cx, "row_too_big", &[]));
    }
    if columns
        .iter()
        .any(|c| NOT_STORED.contains(&c.base.as_str()))
    {
        return Err(miss());
    }
    // The order of a key over several columns is not kept.
    renderable &= columns.iter().filter(|c| c.primary).count() <= 1;
    let columns = columns
        .into_iter()
        .zip(defaults)
        .enumerate()
        .map(|(i, (c, default))| {
            renderable &= c.comment.is_none() && c.text.is_default();
            SessionColumn {
                ty: type_text(&c),
                nullable: c.nullable != Some(false) && !c.primary,
                primary: c.primary,
                unique: c.unique,
                multiple: multiples.contains(&i) && !c.primary && !c.unique,
                auto_increment: c.auto,
                default,
                name: c.name,
            }
        })
        .collect();
    Ok(Checked {
        columns,
        renderable,
        notes,
    })
}

/// The bytes a column adds to a key; an error for one that no key may hold.
fn key_part(cx: &Cx<'_>, c: &Column, width: u64) -> Result<u64, Stop> {
    match c.base.as_str() {
        "tinytext" | "text" | "mediumtext" | "longtext" | "tinyblob" | "blob" | "mediumblob"
        | "longblob" => Err(refuse(cx, "blob_key", &[("column", &c.name)])),
        "json" => Err(refuse(cx, "json_key", &[("column", &c.name)])),
        "varchar" | "char" => {
            let bytes = c.args.first().copied().unwrap_or(1).saturating_mul(width);
            if bytes > cx.spec.limits.key_bytes {
                return Err(refuse(cx, "key_too_long", &[]));
            }
            Ok(bytes)
        }
        _ => Ok(row_bytes(c, width)),
    }
}

/// Table options after the column list.
pub(crate) fn options(cx: &Cx<'_>, cur: &mut Cursor<'_>) -> Result<Options, Stop> {
    let mut out = Options::default();
    let mut notes = Vec::new();
    while !cur.done() {
        cur.punct(",");
        cur.word("default");
        let auto = cur.word("auto_increment");
        let engine = cur.word("engine");
        let charset = cur.words(&["character", "set"]) || cur.word("charset");
        let collate = cur.word("collate");
        let comment = cur.word("comment");
        let row_format = cur.word("row_format");
        if !(auto || engine || charset || collate || comment || row_format) {
            return Err(miss());
        }
        if cur.peek().is_some_and(|t| t.value == "=") {
            cur.advance();
        }
        if charset {
            let v = name_value(cur)?;
            out.text.set_charset(cx, &v, &mut notes)?;
            continue;
        }
        if collate {
            let v = name_value(cur)?;
            out.text.set_collation(cx, &v, &mut notes)?;
            continue;
        }
        let value = cur.advance().ok_or_else(miss)?;
        if auto {
            out.next_auto = match width(value) {
                Some(n) => n.max(1),
                None => return Err(syntax(cx, Some(value))),
            };
        } else if comment {
            if value.kind != TokenKind::String {
                return Err(syntax(cx, Some(value)));
            }
            out.comment = value.value.chars().count();
            out.plain = false;
        } else if row_format {
            let formats = [
                "default",
                "dynamic",
                "fixed",
                "compressed",
                "redundant",
                "compact",
            ];
            if !formats.iter().any(|f| value.value.eq_ignore_ascii_case(f)) {
                return Err(syntax(cx, Some(value)));
            }
            out.plain = false;
        } else {
            // An engine is named by a word or a string; a reserved word or anything else is a
            // syntax error.
            let name = match value.kind {
                TokenKind::Word if !cx.is_reserved(&value.value) => cx
                    .req
                    .statement
                    .raw
                    .get(value.span.clone())
                    .unwrap_or(&value.value)
                    .to_owned(),
                TokenKind::String | TokenKind::QuotedIdent => value.value.clone(),
                _ => return Err(syntax(cx, Some(value))),
            };
            let usable = listing(cx, "engines")?.into_iter().find(|r| {
                let listed = r.first().map(String::as_str).unwrap_or_default();
                listed.eq_ignore_ascii_case(&name)
                    || (name.eq_ignore_ascii_case("heap") && listed == "MEMORY")
                    || (name.eq_ignore_ascii_case("merge") && listed == "MRG_MYISAM")
            });
            let supported = usable.filter(|r| r.get(1).is_some_and(|s| s != "NO"));
            let Some(row) = supported else {
                return Err(refuse(cx, "unknown_engine", &[("name", &name)]));
            };
            match row.first().map(String::as_str) {
                Some("InnoDB") => {}
                // Tables of these are made all the same; what else they do differently is
                // not kept, so their definition is not written back.
                Some("MyISAM" | "MEMORY" | "ARCHIVE" | "BLACKHOLE") => out.plain = false,
                _ => return Err(miss()),
            }
        }
    }
    out.plain &= out.text.is_default();
    out.notes = notes;
    Ok(out)
}

/// `[DEFAULT] CHARACTER SET …`, `COLLATE …`, `ENCRYPTION …` of `CREATE DATABASE`: the
/// warnings, or the error.
pub(crate) fn database_options(cx: &Cx<'_>, cur: &mut Cursor<'_>) -> Result<Vec<Note>, Stop> {
    let mut text = Text::default();
    let mut notes = Vec::new();
    while !cur.done() {
        cur.word("default");
        let charset = cur.words(&["character", "set"]) || cur.word("charset");
        let collate = !charset && cur.word("collate");
        let encryption = !charset && !collate && cur.word("encryption");
        if !(charset || collate || encryption) {
            return Err(miss());
        }
        if cur.peek().is_some_and(|t| t.value == "=") {
            cur.advance();
        }
        if charset {
            let v = name_value(cur)?;
            text.set_charset(cx, &v, &mut notes)?;
        } else if collate {
            let v = name_value(cur)?;
            text.set_collation(cx, &v, &mut notes)?;
        } else {
            let v = name_value(cur)?;
            if !v.eq_ignore_ascii_case("n") && !v.eq_ignore_ascii_case("y") {
                return Err(miss());
            }
        }
    }
    Ok(notes)
}
