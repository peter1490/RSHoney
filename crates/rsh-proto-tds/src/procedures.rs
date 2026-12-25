//! How the recorded server answers a call of a procedure that no exchange answers: how it
//! reads the name, which names it has or refuses, and what it says of the others.
//!
//! The block is the `procedures` member of an exchange descriptor. Every table in it is data
//! of that server; this module only walks them. It applies to `EXEC name arguments`, to a
//! batch that starts with a name, and to a remote procedure call by name. Where the request
//! is one it cannot read the way the server would (a variable, `OUTPUT`, a second statement,
//! four name parts) nothing is claimed, and the request is a miss like any other.
//!
//! ```yaml
//! procedures:
//!   databases: { master: "master_", northwind: "" }   # prefix of a database's schema names
//!   database_schemas: [ dbo, guest ]                  # schemas every database has
//!   default_schema: dbo                               # of `database..name`
//!   schemas: { sys: sys, information_schema: information_schema_tsql }
//!   system_prefix: sp_                                # `dbo.` and `database..` are left off
//!   system_schema: sys
//!   max_name_length: 63                               # longer names: nothing is claimed
//!   known: "sp_who getdate"                           # names the server has
//!   known_in: { master_dbo: [ xp_qv ] }               # names of one database's schema
//!   keywords: "select merge"                          # a batch starting so is not a call
//!   exec_keywords: "select public"                    # no name after EXEC
//!   rpc_keywords: "select public"                     # no name in a remote procedure call
//!   unclaimed_schemas: [ pg_toast ]                   # schemas answered in ways of their own
//!   refused: "sp_addlogin"                            # refused when written unqualified
//!   refused_response: [ ... ]                         # {match1}: the name as written
//!   missing: [ ... ]                                  # {signature}: name(types)
//!   unknown_schema: [ ... ]                           # {match1}
//!   unknown_database: [ ... ]                         # {match1}
//!   unknown_database_system: [ ... ]                  # a system procedure in a batch
//!   empty_name: [ ... ]                               # a call by an empty name
//!   literal_types: { string: unknown, national_string: nvarchar, integer: integer,
//!                    bigint: bigint, numeric: numeric, binary: varbinary, other: unknown }
//!   parameter_types: [ { codes: [ 38 ], len: 4, name: integer } ]
//! ```

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::codec::request::RpcCall;
use crate::codec::types::TypeInfo;
use crate::spec::{TokenSpec, check};
use crate::sql::lexer::{Kind, Token, lex};

/// Most tokens of a batch looked at; a longer one is not claimed.
const MAX_TOKENS: usize = 2048;
/// Longest batch looked at, in bytes.
const MAX_TEXT: usize = 16 * 1024;
/// Most arguments of a call named in an answer.
const MAX_ARGUMENTS: usize = 100;
/// Longest `name(types)` put into an answer, in characters.
pub(crate) const MAX_SIGNATURE: usize = 2048;
/// Most parts of a name that is read: `database.schema.name`.
const MAX_PARTS: usize = 3;

/// The names the server gives the types of the literals of a batch.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiteralTypes {
    /// `'…'`.
    pub string: String,
    /// `N'…'`.
    pub national_string: String,
    /// A whole number of 32 bits.
    pub integer: String,
    /// A whole number of 64 bits.
    pub bigint: String,
    /// Any other number.
    pub numeric: String,
    /// `0x…`.
    pub binary: String,
    /// `NULL`, `DEFAULT` and bare or delimited words.
    pub other: String,
}

/// The name the server gives the type of a parameter of a remote procedure call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParameterType {
    /// Type codes.
    pub codes: Vec<u8>,
    /// Only for a type declared with this maximum length (`INTN`, `FLTN` and the like).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub len: Option<u8>,
    /// Name shown.
    pub name: String,
}

/// The `procedures` block of an exchange descriptor.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Procedures {
    /// The databases there are (lower case), to the prefix of the schemas each one owns.
    pub databases: BTreeMap<String, String>,
    /// Schemas every database has.
    pub database_schemas: Vec<String>,
    /// Schema meant by `database..name`.
    pub default_schema: String,
    /// The other schemas (lower case) to how an answer names them.
    pub schemas: BTreeMap<String, String>,
    /// Prefix of system procedures, whose `dbo.` and `database..` qualifiers are left off.
    pub system_prefix: String,
    /// Schema of the system procedures: one asked from there is the same as unqualified.
    pub system_schema: String,
    /// Longest name (in characters) that is claimed to be missing.
    pub max_name_length: usize,
    /// Names the server has, lower case, separated by white space.
    pub known: String,
    /// Names that one database's schema (its full name) has.
    #[serde(default)]
    pub known_in: BTreeMap<String, Vec<String>>,
    /// Words that do not start a call when a batch starts with them.
    pub keywords: String,
    /// Words that are no name after `EXEC`.
    pub exec_keywords: String,
    /// Words that are no part of the name of a remote procedure call.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rpc_keywords: String,
    /// Schemas of which the server says something that is not modelled: nothing is claimed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unclaimed_schemas: Vec<String>,
    /// Names refused when written without a qualifier, lower case.
    pub refused: String,
    /// What a refused name is answered with (`{match1}`: the name as written).
    pub refused_response: Vec<TokenSpec>,
    /// What a missing procedure is answered with (`{signature}`).
    pub missing: Vec<TokenSpec>,
    /// A schema there is none of (`{match1}`).
    pub unknown_schema: Vec<TokenSpec>,
    /// A database there is none of (`{match1}`).
    pub unknown_database: Vec<TokenSpec>,
    /// The same for a system procedure called in a batch (`{match1}`).
    pub unknown_database_system: Vec<TokenSpec>,
    /// A remote procedure call by an empty name.
    pub empty_name: Vec<TokenSpec>,
    /// Types of literals.
    pub literal_types: LiteralTypes,
    /// Types of parameters.
    pub parameter_types: Vec<ParameterType>,
}

/// An argument of a call, as far as the server's answer depends on it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Argument {
    /// `@name`, lower case.
    name: Option<String>,
    /// Name of its type.
    type_name: String,
    /// As written in a batch (empty for a call by RPC).
    text: String,
}

/// What to do about a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verdict<'a> {
    /// The server has the name. When it was written with qualifiers a system procedure does
    /// not need, the answers recorded for `call` in the database `database` apply.
    Known {
        /// The call without them.
        call: Option<Stripped>,
    },
    /// Answer with these tokens.
    Say {
        /// Rule name, for events.
        rule: &'static str,
        /// Tokens.
        response: &'a [TokenSpec],
        /// `{signature}`.
        signature: String,
        /// `{match1}`.
        word: String,
    },
    /// Nothing is claimed.
    Unclaimed,
}

/// A qualified call of a system procedure with its qualifiers left off.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Stripped {
    /// The name alone, as written.
    pub(crate) name: String,
    /// The batch `EXEC name arguments`.
    pub(crate) batch: String,
    /// The database the answer is that of: the one named, else the current one.
    pub(crate) database: String,
}

/// The block, checked and indexed.
#[derive(Debug)]
pub(crate) struct Compiled {
    data: Procedures,
    known: HashSet<String>,
    refused: HashSet<String>,
    keywords: HashSet<String>,
    exec_keywords: HashSet<String>,
    rpc_keywords: HashSet<String>,
}

fn words(text: &str) -> HashSet<String> {
    text.split_whitespace().map(str::to_lowercase).collect()
}

/// A name part without its delimiters.
fn plain(token: &Token) -> Option<String> {
    match token.kind {
        // `name@variable` is read as two things, not as one name.
        Kind::Word if token.raw.contains('@') => None,
        Kind::Word => Some(token.raw.clone()),
        Kind::Delimited => {
            let close = if token.raw.starts_with('[') { ']' } else { '"' };
            let inner = token.raw.get(1..)?.strip_suffix(close)?;
            Some(inner.replace(&format!("{close}{close}"), &close.to_string()))
        }
        _ => None,
    }
}

/// The parts of the name at `at`, and where what follows starts.
fn name_parts(tokens: &[Token], mut at: usize) -> Option<(Vec<String>, usize)> {
    let mut parts = Vec::new();
    loop {
        // A name of more parts is read by nothing here.
        if parts.len() > MAX_PARTS {
            return None;
        }
        let token = tokens.get(at)?;
        if token.is_punct('.') {
            parts.push(String::new());
            at = at.checked_add(1)?;
            continue;
        }
        parts.push(plain(token)?);
        at = at.checked_add(1)?;
        if !tokens.get(at).is_some_and(|t| t.is_punct('.')) {
            return Some((parts, at));
        }
        at = at.checked_add(1)?;
    }
}

impl Compiled {
    pub(crate) fn new(data: Procedures) -> Result<Self, String> {
        for (name, specs) in [
            ("refused_response", &data.refused_response),
            ("missing", &data.missing),
            ("unknown_schema", &data.unknown_schema),
            ("unknown_database", &data.unknown_database),
            ("unknown_database_system", &data.unknown_database_system),
            ("empty_name", &data.empty_name),
        ] {
            check(specs).map_err(|e| format!("procedures.{name}: {e}"))?;
        }
        Ok(Self {
            known: words(&data.known),
            refused: words(&data.refused),
            keywords: words(&data.keywords),
            exec_keywords: words(&data.exec_keywords),
            rpc_keywords: words(&data.rpc_keywords),
            data,
        })
    }

    fn literal(&self, token: &Token, negative: bool) -> Option<&str> {
        let t = &self.data.literal_types;
        Some(match token.kind {
            // Only an upper-case `N` marks a national string here; `n'...'` is read as
            // something else.
            Kind::String if token.national && token.raw.starts_with('n') => return None,
            Kind::String if token.national => &t.national_string,
            Kind::String => &t.string,
            Kind::Binary => &t.binary,
            Kind::Number => match token.raw.parse::<u64>() {
                Ok(v) if v <= i32::MAX as u64 + u64::from(negative) => &t.integer,
                Ok(v) if v <= i64::MAX as u64 + u64::from(negative) => &t.bigint,
                _ => &t.numeric,
            },
            Kind::Delimited => &t.other,
            Kind::Word => {
                let word = token.value.to_lowercase();
                if !matches!(word.as_str(), "null" | "default")
                    && (self.exec_keywords.contains(&word) || matches!(&*word, "output" | "out"))
                {
                    return None;
                }
                &t.other
            }
            _ => return None,
        })
    }

    /// The arguments from `at` to the end of the batch; `None` when they cannot be read.
    fn arguments(&self, tokens: &[Token], mut at: usize) -> Option<Vec<Argument>> {
        let ends = |at: usize| {
            tokens
                .get(at..)
                .is_none_or(|rest| rest.iter().all(|t| t.is_punct(';')))
        };
        let mut out: Vec<Argument> = Vec::new();
        if ends(at) {
            return Some(out);
        }
        loop {
            let mut argument = Argument {
                name: None,
                type_name: String::new(),
                text: String::new(),
            };
            let first = tokens.get(at)?;
            if first.kind == Kind::Variable
                && tokens
                    .get(at.checked_add(1)?)
                    .is_some_and(|t| t.is_punct('='))
            {
                argument.name = Some(first.raw.to_ascii_lowercase());
                argument.text = format!("{} = ", first.raw);
                at = at.checked_add(2)?;
            } else if out.iter().any(|a| a.name.is_some()) {
                // A positional argument after a named one is a syntax error.
                return None;
            }
            let mut token = tokens.get(at)?;
            let negative = token.is_punct('-');
            if negative || token.is_punct('+') {
                argument.text.push_str(&token.raw);
                at = at.checked_add(1)?;
                token = tokens.get(at)?;
                if token.kind != Kind::Number {
                    return None;
                }
            }
            argument.type_name = self.literal(token, negative)?.to_owned();
            argument.text.push_str(&token.raw);
            out.push(argument);
            if out.len() > MAX_ARGUMENTS {
                return None;
            }
            at = at.checked_add(1)?;
            if ends(at) {
                return Some(out);
            }
            if !tokens.get(at)?.is_punct(',') {
                return None;
            }
            at = at.checked_add(1)?;
        }
    }

    /// What to do about a batch in the database `current`.
    pub(crate) fn batch(&self, text: &str, current: &str) -> Verdict<'_> {
        if text.len() > MAX_TEXT {
            return Verdict::Unclaimed;
        }
        let lexed = lex(text, MAX_TOKENS);
        if lexed.truncated || lexed.unterminated {
            return Verdict::Unclaimed;
        }
        let tokens = &lexed.tokens;
        let Some(first) = tokens.first() else {
            return Verdict::Unclaimed;
        };
        let exec = first.is_word("EXEC") || first.is_word("EXECUTE");
        let start = usize::from(exec);
        let Some((parts, after)) = name_parts(tokens, start) else {
            return Verdict::Unclaimed;
        };
        // A keyword where the name starts or ends is read as something else than a name.
        let word = |t: Option<&Token>, set: &HashSet<String>| {
            t.is_some_and(|t| t.kind == Kind::Word && set.contains(&t.value.to_lowercase()))
        };
        let head = tokens.get(start);
        let starting = if exec {
            &self.exec_keywords
        } else {
            &self.keywords
        };
        let rest = tokens
            .get(start.saturating_add(1)..after)
            .unwrap_or_default();
        if word(head, starting) || rest.iter().any(|t| word(Some(t), &self.exec_keywords)) {
            return Verdict::Unclaimed;
        }
        let Some(arguments) = self.arguments(tokens, after) else {
            return Verdict::Unclaimed;
        };
        self.resolve(&parts, &arguments, current, false)
    }

    fn parameter_type(&self, info: &TypeInfo) -> Option<&str> {
        let declared = match info {
            TypeInfo::ByteLen { len, .. } => Some(*len),
            _ => None,
        };
        self.data
            .parameter_types
            .iter()
            .find(|p| {
                p.codes.contains(&info.code()) && p.len.is_none_or(|len| declared == Some(len))
            })
            .map(|p| p.name.as_str())
    }

    /// What to do about a call by name in the database `current`.
    pub(crate) fn call(&self, call: &RpcCall, name: &str, current: &str) -> Verdict<'_> {
        if !call.complete || call.params.len() > MAX_ARGUMENTS || name.len() > MAX_TEXT {
            return Verdict::Unclaimed;
        }
        let mut arguments: Vec<Argument> = Vec::new();
        for p in &call.params {
            let name = match p.name.as_str() {
                "" if arguments.iter().any(|a| a.name.is_some()) => return Verdict::Unclaimed,
                "" => None,
                n if n.starts_with('@') => Some(n.to_ascii_lowercase()),
                _ => return Verdict::Unclaimed,
            };
            let Some(type_name) = self.parameter_type(&p.type_info) else {
                return Verdict::Unclaimed;
            };
            arguments.push(Argument {
                name,
                type_name: type_name.to_owned(),
                text: String::new(),
            });
        }
        let lexed = lex(name, MAX_TOKENS);
        if lexed.truncated || lexed.unterminated {
            return Verdict::Unclaimed;
        }
        if lexed.tokens.is_empty() {
            return Verdict::Say {
                rule: "procedure:empty-name",
                response: &self.data.empty_name,
                signature: String::new(),
                word: String::new(),
            };
        }
        match name_parts(&lexed.tokens, 0) {
            Some((parts, after))
                if after == lexed.tokens.len()
                    && !parts
                        .iter()
                        .any(|p| self.rpc_keywords.contains(&p.to_lowercase())) =>
            {
                self.resolve(&parts, &arguments, current, true)
            }
            _ => Verdict::Unclaimed,
        }
    }

    fn resolve(
        &self,
        parts: &[String],
        arguments: &[Argument],
        current: &str,
        by_rpc: bool,
    ) -> Verdict<'_> {
        let data = &self.data;
        if parts.len() > MAX_PARTS {
            return Verdict::Unclaimed;
        }
        let mut reversed = parts.iter().rev();
        let Some(written) = reversed.next() else {
            return Verdict::Unclaimed;
        };
        let name = written.to_ascii_lowercase();
        if name.is_empty() || name.chars().count() > data.max_name_length {
            return Verdict::Unclaimed;
        }
        let part = |p: Option<&String>| p.filter(|p| !p.is_empty()).map(|p| p.to_ascii_lowercase());
        let schema = part(reversed.next());
        let database = part(reversed.next());
        let say = |rule, response, word: String| Verdict::Say {
            rule,
            response,
            signature: String::new(),
            word,
        };
        if parts.len() == 1 && self.refused.contains(&name) {
            return say("procedure:refused", &data.refused_response, written.clone());
        }
        let system = !data.system_prefix.is_empty() && name.starts_with(&data.system_prefix);
        let current = current.to_lowercase();
        if let Some(database) = &database
            && !data.databases.contains_key(database)
        {
            let response = if system && !by_rpc {
                &data.unknown_database_system
            } else {
                &data.unknown_database
            };
            return say("procedure:unknown-database", response, database.clone());
        }
        if schema
            .as_ref()
            .is_some_and(|s| data.unclaimed_schemas.contains(s))
        {
            return Verdict::Unclaimed;
        }
        let per_database = |s: &str| data.database_schemas.iter().any(|d| d == s);
        let prefix = |database: &str| data.databases.get(database).map_or("", String::as_str);
        if let Some(schema) = &schema
            && !per_database(schema)
            && !data.schemas.contains_key(schema)
        {
            // Another database's schema is named with that database in front of it.
            let of = database
                .as_deref()
                .filter(|d| *d != current)
                .map_or("", prefix);
            return say(
                "procedure:unknown-schema",
                &data.unknown_schema,
                format!("{of}{schema}"),
            );
        }
        // A system procedure is the same one from `dbo` and from every database.
        let default = data.default_schema.as_str();
        let plain_system = system && schema.as_deref().is_none_or(|s| s == default);
        let owned = |full: &str| {
            data.known_in
                .get(full)
                .is_some_and(|names| names.contains(&name))
        };
        let (shown, known) = if plain_system {
            (name.clone(), self.known.contains(&name))
        } else {
            let schema = match (&schema, &database) {
                (Some(s), _) => Some(s.as_str()),
                (None, Some(_)) => Some(data.default_schema.as_str()),
                (None, None) => None,
            };
            match schema {
                None => (name.clone(), self.known.contains(&name)),
                Some(s) if per_database(s) => {
                    let of = database.as_deref().unwrap_or(&current);
                    let full = format!("{}{s}", prefix(of));
                    let shown = if database.as_deref().is_none_or(|d| d == current) {
                        format!("{s}.{name}")
                    } else {
                        format!("{full}.{name}")
                    };
                    (shown, owned(&full))
                }
                Some(s) => {
                    let s = data.schemas.get(s).map_or(s, String::as_str);
                    (format!("{s}.{name}"), self.known.contains(&name))
                }
            }
        };
        if known {
            let strippable = system
                && parts.len() > 1
                && schema
                    .as_deref()
                    .is_none_or(|s| s == default || s == data.system_schema);
            let call = strippable.then(|| {
                let list: Vec<&str> = arguments.iter().map(|a| a.text.as_str()).collect();
                let mut batch = format!("EXEC {written}");
                if !list.is_empty() {
                    batch.push(' ');
                    batch.push_str(&list.join(", "));
                }
                Stripped {
                    name: written.clone(),
                    batch,
                    database: database.clone().unwrap_or_else(|| current.clone()),
                }
            });
            return Verdict::Known { call };
        }
        let mut signature = format!("{shown}(");
        for (i, a) in arguments.iter().enumerate() {
            if i > 0 {
                signature.push_str(", ");
            }
            if let Some(n) = &a.name {
                signature.push_str(n);
                signature.push_str(" => ");
            }
            signature.push_str(&a.type_name);
        }
        signature.push(')');
        if signature.chars().count() > MAX_SIGNATURE {
            return Verdict::Unclaimed;
        }
        Verdict::Say {
            rule: "procedure:missing",
            response: &data.missing,
            signature,
            word: String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::codec::request::{ProcRef, RpcParam};
    use crate::codec::types::RawValue;

    fn block() -> Compiled {
        Compiled::new(Procedures {
            databases: [("master", "master_"), ("app", "")]
                .iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect(),
            database_schemas: vec!["dbo".into(), "guest".into()],
            default_schema: "dbo".into(),
            schemas: [
                ("sys", "sys"),
                ("information_schema", "information_schema_x"),
            ]
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect(),
            system_prefix: "sp_".into(),
            system_schema: "sys".into(),
            max_name_length: 20,
            known: "sp_who getdate".into(),
            known_in: [("master_dbo".to_owned(), vec!["xp_here".to_owned()])].into(),
            keywords: "select".into(),
            exec_keywords: "select public".into(),
            refused: "sp_no".into(),
            literal_types: LiteralTypes {
                string: "s".into(),
                national_string: "n".into(),
                integer: "i".into(),
                bigint: "b".into(),
                numeric: "d".into(),
                binary: "x".into(),
                other: "o".into(),
            },
            parameter_types: vec![ParameterType {
                codes: vec![0x26],
                len: Some(4),
                name: "int".into(),
            }],
            ..Procedures::default()
        })
        .unwrap()
    }

    fn said(v: Verdict<'_>) -> String {
        match v {
            Verdict::Say {
                rule,
                signature,
                word,
                ..
            } => format!("{rule} {signature}{word}"),
            Verdict::Known { call: None } => "known".into(),
            Verdict::Known { call: Some(s) } => format!("known as `{}` in {}", s.batch, s.database),
            Verdict::Unclaimed => "unclaimed".into(),
        }
    }

    #[test]
    fn names_are_resolved_by_the_tables() {
        let p = block();
        let say = |text: &str, db: &str| said(p.batch(text, db));
        for (text, db, expected) in [
            ("EXEC Nope", "app", "procedure:missing nope()"),
            ("nope 'a', 1", "app", "procedure:missing nope(s, i)"),
            (
                "EXEC nope @A = -2147483649, @b=N'x';",
                "app",
                "procedure:missing nope(@a => b, @b => n)",
            ),
            (
                "EXEC master..nope",
                "app",
                "procedure:missing master_dbo.nope()",
            ),
            (
                "EXEC master..nope",
                "master",
                "procedure:missing dbo.nope()",
            ),
            ("EXEC master..sp_nope", "app", "procedure:missing sp_nope()"),
            ("EXEC sys.sp_nope", "app", "procedure:missing sys.sp_nope()"),
            (
                "EXEC information_schema.a",
                "app",
                "procedure:missing information_schema_x.a()",
            ),
            ("EXEC sp_who", "app", "known"),
            (
                "EXEC master..sp_who 'a'",
                "app",
                "known as `EXEC sp_who 'a'` in master",
            ),
            (
                "EXEC [dbo].[sp_who]",
                "app",
                "known as `EXEC sp_who` in app",
            ),
            ("EXEC sys.getdate", "app", "known"),
            ("EXEC dbo.getdate", "app", "procedure:missing dbo.getdate()"),
            ("EXEC master..xp_here", "app", "known"),
            ("EXEC xp_here", "app", "procedure:missing xp_here()"),
            ("EXEC Sp_No 1", "app", "procedure:refused Sp_No"),
            ("EXEC dbo.sp_no", "app", "procedure:missing sp_no()"),
            ("EXEC gone..nope", "app", "procedure:unknown-database gone"),
            ("EXEC gone.nope", "app", "procedure:unknown-schema gone"),
            ("select 1", "app", "unclaimed"),
            ("EXEC public.nope", "app", "unclaimed"),
            ("EXEC @r = nope", "app", "unclaimed"),
            ("EXEC nope @v", "app", "unclaimed"),
            ("EXEC nope 'a' OUTPUT", "app", "unclaimed"),
            ("EXEC nope; SELECT 1", "app", "unclaimed"),
            ("EXEC a.b.c.d", "app", "unclaimed"),
            ("EXEC (N'x')", "app", "unclaimed"),
            ("EXEC aaaaaaaaaaaaaaaaaaaaa", "app", "unclaimed"),
            ("nope = 1", "app", "unclaimed"),
        ] {
            assert_eq!(say(text, db), expected, "{text} in {db}");
        }
    }

    #[test]
    fn calls_by_name_are_resolved_by_the_tables() {
        let p = block();
        let int = |name: &str| RpcParam {
            name: name.into(),
            status: 0,
            type_info: TypeInfo::ByteLen { ty: 0x26, len: 4 },
            value: RawValue::new(vec![1, 0, 0, 0]),
        };
        let call = |name: &str, params: Vec<RpcParam>| RpcCall {
            proc: ProcRef::Name { name: name.into() },
            option_flags: 0,
            params,
            complete: true,
        };
        for (name, params, expected) in [
            (
                "nope",
                vec![int(""), int("@B")],
                "procedure:missing nope(int, @b => int)",
            ),
            ("", vec![], "procedure:empty-name "),
            ("a b", vec![], "unclaimed"),
            ("nope", vec![int("b")], "unclaimed"),
            ("nope", vec![int("@a"), int("")], "unclaimed"),
            ("gone..sp_x", vec![], "procedure:unknown-database gone"),
        ] {
            let c = call(name, params);
            assert_eq!(said(p.call(&c, name, "app")), expected, "{name}");
        }
    }

    proptest! {
        #[test]
        fn any_text_is_resolved_without_a_panic(text in "\\PC{0,200}", db in "[a-z]{0,8}") {
            let p = block();
            let _ = p.batch(&text, &db);
            let call = RpcCall {
                proc: ProcRef::Name { name: text.clone() },
                option_flags: 0,
                params: Vec::new(),
                complete: true,
            };
            let _ = p.call(&call, &text, &db);
        }

        #[test]
        fn statements_of_names_and_punctuation_are_resolved_without_a_panic(
            text in "(EXEC )?[a-z_.\\[\\]@=', 0-9;xN+-]{0,60}"
        ) {
            let _ = block().batch(&text, "app");
        }
    }
}
