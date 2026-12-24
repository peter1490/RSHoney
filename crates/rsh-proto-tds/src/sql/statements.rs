//! Recognition of the few statements whose effect on session state clients observe:
//! `USE`, `SET` (driver preambles), and transaction control. Everything else is left to the
//! responder.

use super::lexer::{Kind, Token, split_semicolons};

/// The name given to a transaction or a save point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TranName {
    /// A word or a delimited identifier, as written, without its delimiters.
    Name(String),
    /// A variable (`@name`): a batch of one statement cannot have declared it.
    Variable(String),
}

/// What a whole batch is, when it is one of the built-in forms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Builtin {
    /// `USE <database>`.
    Use(String),
    /// Only `SET` options: `(name, value)` pairs in order.
    SetOptions(Vec<(String, String)>),
    /// `BEGIN TRAN[SACTION] [name]`.
    BeginTransaction(Option<TranName>),
    /// `COMMIT [TRAN[SACTION] | WORK] [name]`.
    Commit(Option<TranName>),
    /// `ROLLBACK [TRAN[SACTION] | WORK] [name]`.
    Rollback(Option<TranName>),
    /// `SAVE TRAN[SACTION] name`.
    Save(TranName),
}

fn tran_name(t: &Token) -> Option<TranName> {
    match t.kind {
        Kind::Variable => Some(TranName::Variable(t.raw.clone())),
        Kind::Delimited => name_of(t).map(TranName::Name),
        Kind::Word => Some(TranName::Name(t.raw.clone())),
        _ => None,
    }
}

/// The name of a `COMMIT` or `ROLLBACK` tail that [`tran_tail_ok`] takes.
fn tail_name(rest: &[Token]) -> Option<TranName> {
    match rest {
        [_, n] => tran_name(n),
        _ => None,
    }
}

fn name_of(t: &Token) -> Option<String> {
    match t.kind {
        Kind::Word | Kind::Delimited => Some(match t.kind {
            // Keep the client's spelling for database names.
            Kind::Delimited => {
                let inner = t.raw.get(1..).unwrap_or("");
                let inner = inner
                    .strip_suffix(']')
                    .or_else(|| inner.strip_suffix('"'))
                    .unwrap_or(inner);
                inner.replace("]]", "]").replace("\"\"", "\"")
            }
            _ => t.raw.clone(),
        }),
        _ => None,
    }
}

fn set_statement(toks: &[Token]) -> Option<Vec<(String, String)>> {
    let first = toks.first()?;
    if first.kind != Kind::Word {
        return None;
    }
    if first.value == "TRANSACTION" {
        let level = toks.iter().position(|t| t.is_word("LEVEL"))?;
        let value: Vec<&str> = toks
            .get(level + 1..)?
            .iter()
            .map(|t| t.value.as_str())
            .collect();
        if value.is_empty() {
            return None;
        }
        return Some(vec![(
            "TRANSACTION ISOLATION LEVEL".into(),
            value.join(" "),
        )]);
    }
    let last = toks.last()?;
    if toks.len() >= 2 && (last.is_word("ON") || last.is_word("OFF")) {
        let mut names = Vec::new();
        for t in &toks[..toks.len() - 1] {
            match t.kind {
                Kind::Word => names.push(t.value.clone()),
                Kind::Punct if t.is_punct(',') => {}
                _ => return None,
            }
        }
        if names.is_empty() {
            return None;
        }
        return Some(names.into_iter().map(|n| (n, last.value.clone())).collect());
    }
    // A signed number, as in `SET LOCK_TIMEOUT -1`.
    if let [_, sign, number] = toks
        && (sign.is_punct('-') || sign.is_punct('+'))
        && number.kind == Kind::Number
    {
        return Some(vec![(
            first.value.clone(),
            format!("{}{}", sign.value, number.raw),
        )]);
    }
    if toks.len() == 2
        && matches!(
            toks[1].kind,
            Kind::Word | Kind::Number | Kind::Binary | Kind::String | Kind::Delimited
        )
    {
        let v = match toks[1].kind {
            Kind::String => toks[1].value.clone(),
            Kind::Number | Kind::Binary => toks[1].raw.clone(),
            _ => name_of(&toks[1])?,
        };
        return Some(vec![(first.value.clone(), v)]);
    }
    None
}

fn set_batch(tokens: &[Token]) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    for stmt in split_semicolons(tokens) {
        // Several SET statements may follow each other without a separator.
        let mut starts: Vec<usize> = stmt
            .iter()
            .enumerate()
            .filter(|(_, t)| t.is_word("SET"))
            .map(|(i, _)| i)
            .collect();
        if starts.first() != Some(&0) {
            return None;
        }
        starts.push(stmt.len());
        for w in starts.windows(2) {
            out.extend(set_statement(stmt.get(w[0] + 1..w[1])?)?);
        }
    }
    (!out.is_empty()).then_some(out)
}

fn tran_tail_ok(rest: &[Token]) -> bool {
    match rest {
        [] => true,
        [t] => t.is_word("TRAN") || t.is_word("TRANSACTION") || t.is_word("WORK"),
        [t, n] => {
            (t.is_word("TRAN") || t.is_word("TRANSACTION"))
                && (n.is_name() || n.kind == Kind::Variable)
        }
        _ => false,
    }
}

/// The number of `SET` statements in a batch that [`builtin`] reads as
/// [`Builtin::SetOptions`].
pub fn set_statement_count(tokens: &[Token]) -> usize {
    split_semicolons(tokens)
        .iter()
        .map(|stmt| stmt.iter().filter(|t| t.is_word("SET")).count())
        .sum()
}

/// Recognises a whole batch as one of the built-in forms.
pub fn builtin(tokens: &[Token]) -> Option<Builtin> {
    let stmts = split_semicolons(tokens);
    if stmts.len() == 1 {
        let s = stmts[0];
        match s {
            [u, db] if u.is_word("USE") => return name_of(db).map(Builtin::Use),
            [b, t, rest @ ..]
                if b.is_word("BEGIN") && (t.is_word("TRAN") || t.is_word("TRANSACTION")) =>
            {
                return match rest {
                    [] => Some(Builtin::BeginTransaction(None)),
                    [n] => tran_name(n).map(|n| Builtin::BeginTransaction(Some(n))),
                    _ => None,
                };
            }
            [c, rest @ ..] if c.is_word("COMMIT") && tran_tail_ok(rest) => {
                return Some(Builtin::Commit(tail_name(rest)));
            }
            [r, rest @ ..] if r.is_word("ROLLBACK") && tran_tail_ok(rest) => {
                return Some(Builtin::Rollback(tail_name(rest)));
            }
            [v, t, n] if v.is_word("SAVE") && (t.is_word("TRAN") || t.is_word("TRANSACTION")) => {
                return tran_name(n).map(Builtin::Save);
            }
            _ => {}
        }
    }
    set_batch(tokens).map(Builtin::SetOptions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql::lexer::lex;

    fn b(s: &str) -> Option<Builtin> {
        builtin(&lex(s, 1000).tokens)
    }

    #[test]
    fn recognises_builtins() {
        assert_eq!(b("use [AppDb];"), Some(Builtin::Use("AppDb".into())));
        assert_eq!(b("USE master"), Some(Builtin::Use("master".into())));
        assert_eq!(
            b(
                "set textsize 2147483647 SET ANSI_NULLS, ANSI_WARNINGS ON; set transaction isolation level read committed"
            ),
            Some(Builtin::SetOptions(vec![
                ("TEXTSIZE".into(), "2147483647".into()),
                ("ANSI_NULLS".into(), "ON".into()),
                ("ANSI_WARNINGS".into(), "ON".into()),
                (
                    "TRANSACTION ISOLATION LEVEL".into(),
                    "READ COMMITTED".into()
                ),
            ]))
        );
        assert_eq!(
            b("SET LANGUAGE us_english"),
            Some(Builtin::SetOptions(vec![(
                "LANGUAGE".into(),
                "us_english".into()
            )]))
        );
        assert_eq!(b("begin tran"), Some(Builtin::BeginTransaction(None)));
        assert_eq!(b("COMMIT TRANSACTION"), Some(Builtin::Commit(None)));
        assert_eq!(b("rollback"), Some(Builtin::Rollback(None)));
        let named = |n: &str| Some(TranName::Name(n.into()));
        assert_eq!(
            b("BEGIN TRAN [My T]"),
            Some(Builtin::BeginTransaction(named("My T")))
        );
        assert_eq!(b("commit tran T1"), Some(Builtin::Commit(named("T1"))));
        assert_eq!(
            b("ROLLBACK TRANSACTION @v"),
            Some(Builtin::Rollback(Some(TranName::Variable("@v".into()))))
        );
        assert_eq!(
            b("save tran a;"),
            Some(Builtin::Save(TranName::Name("a".into())))
        );
        for not_one in ["SAVE TRAN", "SAVE TRAN 'x'", "SAVE WORK a", "ROLLBACK a"] {
            assert_eq!(b(not_one), None, "{not_one}");
        }
        assert_eq!(b("SET @x = 1"), None);
        assert_eq!(b("SELECT 1; SET NOCOUNT ON"), None);
        assert_eq!(b("USE a; SELECT 1"), None);
        assert_eq!(b(""), None);
    }
}
