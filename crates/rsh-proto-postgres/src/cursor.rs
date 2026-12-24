//! SQL cursor statements (`DECLARE`, `FETCH`, `MOVE`, `CLOSE`): grammar and motion.
//!
//! The grammar and the position arithmetic are those of the SQL standard as PostgreSQL
//! implements it; tags and errors come from the persona ([`crate::persona::CursorConfig`]).

use crate::sqltok::{Token, TokenKind};
use crate::txmodes::ModeError;

/// `DECLARE name … CURSOR … FOR query`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Declare {
    pub name: String,
    pub binary: bool,
    /// `Some(true)`: `SCROLL`; `Some(false)`: `NO SCROLL`; `None`: neither.
    pub scroll: Option<bool>,
    pub hold: bool,
    /// Byte offset of the query in the tokenised text.
    pub query_start: usize,
    /// Byte offset just past the first token of the query.
    pub query_token_end: usize,
    /// The text after `FOR` starts like a query, the only thing the grammar takes there.
    pub is_query: bool,
}

/// How many rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Count {
    N(i64),
    All,
}

/// A `FETCH` / `MOVE` direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    Forward(Count),
    Backward(Count),
    Absolute(i64),
    Relative(i64),
}

/// A cursor statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CursorStmt {
    Declare(Declare),
    /// `fetch`: `FETCH` (rows returned) or `MOVE`.
    Fetch {
        fetch: bool,
        direction: Direction,
        name: String,
    },
    /// `None`: `CLOSE ALL`.
    Close(Option<String>),
}

fn name_of(t: &Token) -> Option<String> {
    match t.kind {
        TokenKind::Word | TokenKind::QuotedIdent => Some(t.value.clone()),
        _ => None,
    }
}

/// A signed integer at `toks[i..]`: (value, tokens used).
fn signed_int(toks: &[Token], i: usize) -> Option<(i64, usize)> {
    let t = toks.get(i)?;
    let (neg, j) = if t.is_punct("-") {
        (true, i + 1)
    } else if t.is_punct("+") {
        (false, i + 1)
    } else {
        (false, i)
    };
    let n = toks.get(j)?;
    if n.kind != TokenKind::Number {
        return None;
    }
    let v: i64 = n.value.parse().ok()?;
    Some((if neg { v.checked_neg()? } else { v }, j + 1 - i))
}

/// `UPDATE t … WHERE CURRENT OF c` or `DELETE FROM t WHERE CURRENT OF c`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CurrentOf {
    pub delete: bool,
    /// Table name without its schema.
    pub table: String,
    /// The schema, when the statement names one.
    pub schema: Option<String>,
    /// Token index where the relation's name starts.
    pub table_at: usize,
    /// The columns an `UPDATE` assigns, with their token indices.
    pub assigned: Vec<(String, usize)>,
    pub cursor: String,
}

/// The targets of `SET a = …, b = …` in `toks[from..to]`, with their token indices.
fn assigned_columns(toks: &[Token], from: usize, to: usize) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let part = toks.get(..to).unwrap_or(toks);
    let Some(set) = part.iter().skip(from).position(|t| t.is_word("set")) else {
        return out;
    };
    let mut depth = 0usize;
    let mut target = true;
    for (i, t) in part.iter().enumerate().skip(from + set + 1) {
        if std::mem::take(&mut target)
            && let Some(name) = name_of(t)
            && part.get(i + 1).is_some_and(|n| n.is_punct("="))
        {
            out.push((name, i));
        }
        if t.is_punct("(") {
            depth = depth.saturating_add(1);
        } else if t.is_punct(")") {
            depth = depth.saturating_sub(1);
        } else if t.is_punct(",") && depth == 0 {
            target = true;
        }
    }
    out
}

fn without_semicolon(toks: &[Token]) -> &[Token] {
    match toks.split_last() {
        Some((last, head)) if last.is_punct(";") => head,
        _ => toks,
    }
}

/// `[schema .] name` at `toks[i..]`: the name and the index after it.
fn relation(toks: &[Token], i: usize) -> Option<(String, usize)> {
    let first = name_of(toks.get(i)?)?;
    if toks.get(i + 1).is_some_and(|t| t.is_punct(".")) {
        return Some((name_of(toks.get(i + 2)?)?, i + 3));
    }
    Some((first, i + 1))
}

pub(crate) fn current_of(toks: &[Token]) -> Option<CurrentOf> {
    let toks = without_semicolon(toks);
    let (cursor, head) = toks.split_last()?;
    let cursor = name_of(cursor)?;
    let [.., w, c, o] = head else {
        return None;
    };
    if !(w.is_word("where") && c.is_word("current") && o.is_word("of")) {
        return None;
    }
    let delete = toks.first()?.is_word("delete");
    let mut i = if delete {
        if !toks.get(1)?.is_word("from") {
            return None;
        }
        2
    } else if toks.first()?.is_word("update") {
        1
    } else {
        return None;
    };
    if toks.get(i)?.is_word("only") {
        i += 1;
    }
    let (table, after) = relation(toks, i)?;
    let schema = if after == i + 3 {
        toks.get(i).and_then(name_of)
    } else {
        None
    };
    let assigned = if delete {
        Vec::new()
    } else {
        // What follows the assignments is `WHERE CURRENT OF c`.
        assigned_columns(toks, after, toks.len().saturating_sub(4))
    };
    Some(CurrentOf {
        delete,
        table,
        schema,
        table_at: i,
        assigned,
        cursor,
    })
}

/// The table a cursor's query reads row by row, and the single column it is sorted by.
/// `None`: the query is not a plain scan of one table (a join, grouping, a set operation).
pub(crate) fn scanned_table(toks: &[Token]) -> Option<(String, Option<String>)> {
    let toks = without_semicolon(toks);
    if !toks.first()?.is_word("select") {
        return None;
    }
    let plain = !toks.iter().enumerate().any(|(i, t)| {
        [
            "join",
            "group",
            "distinct",
            "union",
            "except",
            "intersect",
            "having",
            "over",
            "limit",
        ]
        .iter()
        .any(|w| t.is_word(w))
            || (toks.get(i + 1).is_some_and(|n| n.is_punct("("))
                && [
                    "count",
                    "sum",
                    "min",
                    "max",
                    "avg",
                    "array_agg",
                    "string_agg",
                ]
                .iter()
                .any(|w| t.is_word(w)))
    });
    let from = toks.iter().position(|t| t.is_word("from"))?;
    let (table, after) = relation(toks, from + 1)?;
    if !plain || toks.get(after).is_some_and(|t| t.is_punct(",")) {
        return None;
    }
    let order = toks.iter().position(|t| t.is_word("order"));
    let sorted = match order {
        None => None,
        Some(i) => {
            let column = name_of(toks.get(i + 2)?)?;
            let rest = toks.get(i + 3..).unwrap_or_default();
            if !rest.iter().all(|t| t.is_word("asc") || t.is_word("desc")) {
                return None;
            }
            Some(column)
        }
    };
    Some((table, sorted))
}

/// Whether `toks` reads a relation of `views` (`schema.name`): after `FROM` or `JOIN`, with
/// its schema, or by its name alone when it is in `pg_catalog`.
fn reads_one_of(toks: &[&Token], views: &[String]) -> bool {
    toks.iter().enumerate().any(|(i, t)| {
        if !(t.is_word("from") || t.is_word("join")) {
            return false;
        }
        let Some(first) = toks.get(i + 1).and_then(|t| name_of(t)) else {
            return false;
        };
        let qualified = toks
            .get(i + 2)
            .is_some_and(|t| t.is_punct("."))
            .then(|| toks.get(i + 3).and_then(|t| name_of(t)))
            .flatten();
        let name = match qualified {
            Some(name) => format!("{first}.{name}"),
            None => format!("pg_catalog.{first}"),
        };
        views.contains(&name)
    })
}

/// Whether the reference's plan of a query can be read backwards without `SCROLL`
/// (cur-scrollability): a scan of one table, sorted or not, can; a query without `FROM`, or
/// with grouping, an aggregate, a set operation, a cross join or row locks cannot, nor can
/// one that reads a view of `forward_only` without sorting it.
pub(crate) fn reads_backward(toks: &[Token], forward_only: &[String]) -> bool {
    let toks = without_semicolon(toks);
    let first = |w: &str| toks.first().is_some_and(|t| t.is_word(w));
    if first("values") || first("table") {
        return true;
    }
    // Words outside parentheses: those of a subquery or an argument list say nothing.
    let mut depth = 0i32;
    let top: Vec<&Token> = toks
        .iter()
        .filter(|t| {
            if t.is_punct("(") {
                depth = depth.saturating_add(1);
            } else if t.is_punct(")") {
                depth = depth.saturating_sub(1);
            }
            depth == 0
        })
        .collect();
    let has = |w: &str| top.iter().any(|t| t.is_word(w));
    if !has("from") {
        return false;
    }
    if has("order") {
        return true;
    }
    if reads_one_of(&top, forward_only) {
        return false;
    }
    if [
        "group",
        "distinct",
        "union",
        "except",
        "intersect",
        "having",
        "for",
    ]
    .iter()
    .any(|w| has(w))
    {
        return false;
    }
    let aggregate = toks.windows(2).any(|w| {
        let call = w.get(1).is_some_and(|t| t.is_punct("("));
        call && w.first().is_some_and(|f| {
            [
                "count",
                "sum",
                "min",
                "max",
                "avg",
                "array_agg",
                "string_agg",
            ]
            .iter()
            .any(|a| f.is_word(a))
        })
    });
    let cross_join = top
        .iter()
        .skip_while(|t| !t.is_word("from"))
        .any(|t| t.is_punct(","));
    !aggregate && !cross_join
}

/// A plain `SELECT` from the `pg_cursors` view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ViewQuery {
    /// `None`: `count(*)`.
    pub columns: Option<Vec<String>>,
    /// Only the cursor of this name (`WHERE name = '…'`).
    pub name: Option<String>,
    /// Column to sort by, and descending.
    pub order: Option<(String, bool)>,
}

/// Parses `SELECT list FROM [pg_catalog.]pg_cursors [WHERE name = '…'] [ORDER BY column
/// [ASC|DESC]]`; an empty column list stands for `*`.
pub(crate) fn view_query(toks: &[Token]) -> Option<ViewQuery> {
    let toks = without_semicolon(toks);
    if !toks.first()?.is_word("select") {
        return None;
    }
    let from = toks.iter().position(|t| t.is_word("from"))?;
    let list = toks.get(1..from)?;
    let columns = match list {
        [star] if star.is_punct("*") => Some(Vec::new()),
        [count, open, star, close]
            if count.is_word("count")
                && open.is_punct("(")
                && star.is_punct("*")
                && close.is_punct(")") =>
        {
            None
        }
        _ => {
            let mut names = Vec::new();
            for (i, t) in list.iter().enumerate() {
                if i % 2 == 0 {
                    names.push(name_of(t)?);
                } else if !t.is_punct(",") {
                    return None;
                }
            }
            if list.len() % 2 == 0 {
                return None;
            }
            Some(names)
        }
    };
    let (relation, after) = relation(toks, from + 1)?;
    if relation != "pg_cursors" {
        return None;
    }
    let mut rest = toks.get(after..)?;
    let mut only = None;
    if let [w, column, equals, value, tail @ ..] = rest
        && w.is_word("where")
        && column.is_word("name")
        && equals.is_punct("=")
        && value.kind == TokenKind::String
    {
        only = Some(value.value.clone());
        rest = tail;
    }
    let order = match rest {
        [] => None,
        [o, b, column, rest @ ..] if o.is_word("order") && b.is_word("by") => {
            let descending = match rest {
                [] => false,
                [d] if d.is_word("asc") => false,
                [d] if d.is_word("desc") => true,
                _ => return None,
            };
            Some((name_of(column)?, descending))
        }
        _ => return None,
    };
    Some(ViewQuery {
        columns,
        name: only,
        order,
    })
}

/// Where the grammar of a `FETCH`, `MOVE` or `CLOSE` ends when it is not one as written: the
/// cursor's name is missing, or tokens are left over behind it. `None` for every other
/// statement.
pub(crate) fn fault(toks: &[Token]) -> Option<ModeError> {
    let toks = match toks.split_last() {
        Some((last, head)) if last.is_punct(";") => head,
        _ => toks,
    };
    let first = toks.first()?;
    let close = first.is_word("close");
    if !close && !first.is_word("fetch") && !first.is_word("move") {
        return None;
    }
    let end = toks.len();
    let word = |i: usize, w: &str| toks.get(i).is_some_and(|t| t.is_word(w));
    let mut i = 1;
    if close {
        i += usize::from(word(i, "all"));
    } else {
        // A direction, where it is not the cursor's name: something follows it.
        let followed = i + 1 < end;
        if followed
            && ["next", "prior", "first", "last"]
                .iter()
                .any(|w| word(i, w))
        {
            i += 1;
        } else if followed && (word(i, "absolute") || word(i, "relative")) {
            if let Some((_, used)) = signed_int(toks, i + 1) {
                i += 1 + used;
            }
        } else if followed && (word(i, "forward") || word(i, "backward")) {
            i += 1;
            if word(i, "all") {
                i += 1;
            } else if let Some((_, used)) = signed_int(toks, i) {
                i += used;
            }
        } else if word(i, "all") {
            i += 1;
        } else if let Some((_, used)) = signed_int(toks, i) {
            i += used;
        }
        if word(i, "from") || word(i, "in") {
            i += 1;
        }
    }
    let at = |i: usize| {
        if i < end {
            ModeError::At(i)
        } else {
            ModeError::End
        }
    };
    // `ALL` closes every cursor; otherwise a name stands here.
    if !(close && word(1, "all")) {
        match toks.get(i) {
            Some(t)
                if t.kind == TokenKind::QuotedIdent
                    || (t.kind == TokenKind::Word
                        && !["all", "from", "in"].iter().any(|w| t.is_word(w))) =>
            {
                i += 1;
            }
            _ => return Some(at(i)),
        }
    }
    (i < end).then_some(ModeError::At(i))
}

/// Parses a cursor statement; `None` when the tokens are not one.
pub(crate) fn parse(toks: &[Token]) -> Option<CursorStmt> {
    let first = toks.first()?;
    if first.is_word("declare") {
        return parse_declare(toks).map(CursorStmt::Declare);
    }
    if first.is_word("close") {
        let t = toks.get(1)?;
        if toks.len() != 2 {
            return None;
        }
        if t.is_word("all") {
            return Some(CursorStmt::Close(None));
        }
        return name_of(t).map(|n| CursorStmt::Close(Some(n)));
    }
    let fetch = if first.is_word("fetch") {
        true
    } else if first.is_word("move") {
        false
    } else {
        return None;
    };
    let rest = toks.get(1..)?;
    // The cursor name is the last token; an optional FROM / IN precedes it.
    let (last, body) = rest.split_last()?;
    let name = name_of(last)?;
    let body = match body.last() {
        Some(t) if t.is_word("from") || t.is_word("in") => body.get(..body.len() - 1)?,
        _ => body,
    };
    let direction = parse_direction(body)?;
    Some(CursorStmt::Fetch {
        fetch,
        direction,
        name,
    })
}

fn parse_direction(t: &[Token]) -> Option<Direction> {
    let Some(first) = t.first() else {
        return Some(Direction::Forward(Count::N(1)));
    };
    let one = |d: Direction| (t.len() == 1).then_some(d);
    let count_at = |i: usize| -> Option<Count> {
        match t.get(i) {
            None => Some(Count::N(1)),
            Some(x) if x.is_word("all") && t.len() == i + 1 => Some(Count::All),
            Some(_) => {
                let (v, used) = signed_int(t, i)?;
                (i + used == t.len()).then_some(Count::N(v))
            }
        }
    };
    let int_at = |i: usize| -> Option<i64> {
        let (v, used) = signed_int(t, i)?;
        (i + used == t.len()).then_some(v)
    };
    if first.is_word("next") {
        return one(Direction::Forward(Count::N(1)));
    }
    if first.is_word("prior") {
        return one(Direction::Backward(Count::N(1)));
    }
    if first.is_word("first") {
        return one(Direction::Absolute(1));
    }
    if first.is_word("last") {
        return one(Direction::Absolute(-1));
    }
    if first.is_word("all") {
        return one(Direction::Forward(Count::All));
    }
    if first.is_word("absolute") {
        return int_at(1).map(Direction::Absolute);
    }
    if first.is_word("relative") {
        return int_at(1).map(Direction::Relative);
    }
    if first.is_word("forward") {
        return count_at(1).map(Direction::Forward);
    }
    if first.is_word("backward") {
        return count_at(1).map(Direction::Backward);
    }
    int_at(0).map(|v| Direction::Forward(Count::N(v)))
}

fn parse_declare(toks: &[Token]) -> Option<Declare> {
    let name = name_of(toks.get(1)?)?;
    let mut i = 2;
    let mut binary = false;
    let mut scroll = None;
    loop {
        let t = toks.get(i)?;
        if t.is_word("cursor") {
            i += 1;
            break;
        }
        if t.is_word("binary") {
            binary = true;
        } else if t.is_word("scroll") {
            scroll = Some(true);
        } else if t.is_word("no") && toks.get(i + 1).is_some_and(|n| n.is_word("scroll")) {
            scroll = Some(false);
            i += 1;
        } else if !(t.is_word("insensitive") || t.is_word("asensitive")) {
            return None;
        }
        i += 1;
    }
    let mut hold = false;
    if toks
        .get(i)
        .is_some_and(|t| t.is_word("with") || t.is_word("without"))
        && toks.get(i + 1).is_some_and(|t| t.is_word("hold"))
    {
        hold = toks.get(i).is_some_and(|t| t.is_word("with"));
        i += 2;
    }
    if !toks.get(i)?.is_word("for") {
        return None;
    }
    let first = toks.get(i + 1)?;
    let is_query = first.is_punct("(")
        || ["select", "values", "with", "table"]
            .iter()
            .any(|w| first.is_word(w));
    Some(Declare {
        name,
        binary,
        scroll,
        hold,
        query_start: first.span.start,
        query_token_end: first.span.end,
        is_query,
    })
}

/// Result of a motion over a cursor of `n` rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Motion {
    /// Rows returned, 1-based, in order.
    pub rows: Vec<usize>,
    /// New position (0 before the first row, `n + 1` after the last).
    pub position: usize,
}

/// Why a cursor declared without `SCROLL` refuses a motion. The reference has two places
/// that refuse: the executor, when rows would be read backwards, and the portal rewind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Violation {
    Backward,
    Rewind,
}

/// Whether a forward-only cursor at `pos` over `n` rows refuses `direction`
/// (`fetch`: `FETCH` rather than `MOVE`).
pub(crate) fn scroll_violation(
    direction: Direction,
    pos: usize,
    n: usize,
    fetch: bool,
) -> Option<Violation> {
    let pos = pos.min(n.saturating_add(1));
    let on_row = (1..=n).contains(&pos);
    match direction {
        // Re-reading the current row steps back and forth.
        Direction::Forward(Count::N(0)) | Direction::Relative(0) => {
            (fetch && on_row).then_some(Violation::Backward)
        }
        Direction::Forward(Count::N(k)) if k < 0 => Some(Violation::Backward),
        Direction::Forward(_) => None,
        Direction::Backward(Count::N(0)) => fetch.then_some(Violation::Backward),
        Direction::Backward(Count::N(k)) if k < 0 => None,
        Direction::Backward(_) => Some(Violation::Backward),
        Direction::Absolute(k) if k > 0 => {
            let k = clamp(k);
            // The reference rewinds to the start when that is nearer than the position.
            if k - 1 <= pos.min(n) / 2 {
                (pos > 0).then_some(Violation::Rewind)
            } else {
                (k <= pos).then_some(Violation::Backward)
            }
        }
        Direction::Absolute(0) => (pos > 0).then_some(Violation::Rewind),
        Direction::Absolute(_) => Some(Violation::Backward),
        Direction::Relative(k) => (k < 0).then_some(Violation::Backward),
    }
}

fn clamp(v: i64) -> usize {
    usize::try_from(v.max(0)).unwrap_or(usize::MAX)
}

/// Moves from `pos` over `n` rows. Row lists are bounded by `n`.
pub(crate) fn motion(direction: Direction, pos: usize, n: usize) -> Motion {
    let end = n.saturating_add(1);
    let pos = pos.min(end);
    let current = |p: usize| -> Vec<usize> {
        if (1..=n).contains(&p) {
            vec![p]
        } else {
            Vec::new()
        }
    };
    match direction {
        Direction::Forward(Count::N(k)) if k < 0 => {
            motion(Direction::Backward(Count::N(k.saturating_neg())), pos, n)
        }
        Direction::Backward(Count::N(k)) if k < 0 => {
            motion(Direction::Forward(Count::N(k.saturating_neg())), pos, n)
        }
        Direction::Forward(Count::N(0))
        | Direction::Backward(Count::N(0))
        | Direction::Relative(0) => Motion {
            rows: current(pos),
            position: pos,
        },
        Direction::Forward(c) => {
            let k = match c {
                Count::All => n,
                Count::N(k) => clamp(k),
            };
            let target = pos.saturating_add(k);
            let last = target.min(n);
            let rows = ((pos + 1)..=last).collect();
            // `ALL` runs off the end even when the count is exact.
            let past = target > n || c == Count::All;
            Motion {
                rows,
                position: if past { end } else { target },
            }
        }
        Direction::Backward(c) => {
            let k = match c {
                Count::All => end,
                Count::N(k) => clamp(k),
            };
            let target = pos.saturating_sub(k);
            let first = target.max(1);
            let rows = (first..pos).rev().filter(|r| *r <= n).collect();
            Motion {
                rows,
                position: target,
            }
        }
        Direction::Absolute(k) if k > 0 => {
            let target = clamp(k);
            if target > n {
                Motion {
                    rows: Vec::new(),
                    position: end,
                }
            } else {
                Motion {
                    rows: vec![target],
                    position: target,
                }
            }
        }
        Direction::Absolute(0) => Motion {
            rows: Vec::new(),
            position: 0,
        },
        Direction::Absolute(k) => {
            let back = clamp(k.saturating_neg());
            if back > n {
                Motion {
                    rows: Vec::new(),
                    position: 0,
                }
            } else {
                let target = end - back;
                Motion {
                    rows: vec![target],
                    position: target,
                }
            }
        }
        Direction::Relative(k) if k > 0 => {
            let target = pos.saturating_add(clamp(k));
            if target > n {
                Motion {
                    rows: Vec::new(),
                    position: end,
                }
            } else {
                Motion {
                    rows: vec![target],
                    position: target,
                }
            }
        }
        Direction::Relative(k) => {
            let back = clamp(k.saturating_neg());
            if back >= pos {
                Motion {
                    rows: Vec::new(),
                    position: 0,
                }
            } else {
                let target = pos - back;
                Motion {
                    rows: current(target),
                    position: target,
                }
            }
        }
    }
}
