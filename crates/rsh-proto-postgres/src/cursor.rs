//! SQL cursor statements (`DECLARE`, `FETCH`, `MOVE`, `CLOSE`): grammar and motion.
//!
//! The grammar and the position arithmetic are those of the SQL standard as PostgreSQL
//! implements it; tags and errors come from the persona ([`crate::persona::CursorConfig`]).

use crate::sqltok::{Token, TokenKind};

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
