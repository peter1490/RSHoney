//! `derive`: builds the recorded-exchange descriptor and the persona's settings list from
//! normalised reference transcripts. Every value written comes from a server reply in the
//! transcripts (or, for setting contexts, from the reference's `pg_settings` dump).
//!
//! What becomes an exchange: every statement a logged-in session sent, except those the
//! engine answers from the persona or the descriptor's session rules — transaction verbs,
//! `SET`/`RESET` of a parameter, `SHOW` of one parameter (and its "unrecognized" error),
//! statements in a failed transaction, empty queries, and extended-protocol errors that are
//! persona errors (duplicate or missing statement or portal, parameter count). Answers that
//! differ between superusers and other roles, or were seen for one of the two only, get a
//! condition on `is_superuser`; bound parameters become `when.params`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use rsh_proto_postgres::codec::FieldDesc;
use rsh_proto_postgres::matcher::MatchRule;
use rsh_proto_postgres::responder::{
    ConnectionKind, CopyInSpec, CopyOutSpec, EffectSpec, ErrorRef, Exchange, Exchanges, ResultSpec,
    SessionRules, ShowColumnName, ShowSpec, TxKind, TxRule, TxStatus, ValueForm, ValueSpec, When,
};
use rsh_proto_postgres::serverfiles::{Arg, FileAnswer, FileCall, canonical_path, parse_call};
use rsh_proto_postgres::sqltok::{Dialect, normalize_text, split_statements, tokenize};
use rsh_proto_postgres::template::Template;
use rsh_proto_postgres::{
    ColumnType, ErrorSpec, FileContent, FileError, FileFunction, ServerFiles,
};

use crate::scenario::{Message, Reply, Scenario, Step, Transcript, unescape};

const D: Dialect = Dialect::POSTGRES;

/// Sort order of connection kinds: normal, logical, physical.
fn kind(c: Option<ConnectionKind>) -> u8 {
    match c {
        Some(ConnectionKind::Logical) => 1,
        Some(ConnectionKind::Physical) => 2,
        _ => 0,
    }
}

/// SQLSTATEs of extended-protocol errors the engine sends from persona keys.
const PERSONA_EXT_ERRORS: &[&str] = &["42P05", "26000", "34000", "08P01", "25P02"];

/// Errors the engine gives by itself, without a recorded exchange: refusals of a read-only
/// transaction or of a block, and what its parser says.
fn engine_answers(query: &str, error: &[u8]) -> bool {
    match sqlstate(error).as_str() {
        "25001" | "25006" => true,
        "42601" => rsh_proto_postgres::parser_refusal(query).is_some_and(|r| {
            let spec = error_spec(error);
            let field = |code: &str| {
                spec.fields
                    .iter()
                    .find(|(c, _)| c == code)
                    .map(|(_, v)| v.as_str().to_owned())
                    .unwrap_or_default()
            };
            r.always
                || (field("P") == r.position.to_string()
                    && field("M").ends_with("at end of input") == r.at_end)
        }),
        _ => false,
    }
}

/// Text parameters of an extended-protocol statement (`None` for a simple query).
type Params = Option<Vec<Option<String>>>;
/// A statement as grouped for derivation: (normalised text, parameters).
type StatementKey = (String, Params);
/// Where a statement was sent: (user, database, inside a transaction block).
type Context = (String, String, bool, u8);
/// One answer variant: (result, parameter types, contexts, statement as first sent).
type Variant = (ResultSpec, Option<Vec<u32>>, Vec<Context>, String);

/// The contexts one statement was seen in, and whether it was answered differently.
struct Spread {
    databases: BTreeSet<String>,
    blocks: BTreeSet<bool>,
    connections: BTreeSet<u8>,
    differ: bool,
}

/// The conditions of one exchange; `None` accepts anything.
struct Condition {
    role: Option<bool>,
    databases: Option<BTreeSet<String>>,
    block: Option<bool>,
    connections: Option<BTreeSet<u8>>,
}

/// One statement and the reference's answer to it.
#[derive(Clone, Debug)]
struct Obs {
    user: String,
    database: String,
    in_block: bool,
    /// A replication connection (`None`: a normal one).
    connection: Option<ConnectionKind>,
    query: String,
    params: Params,
    param_types: Option<Vec<u32>>,
    result: ResultSpec,
}

/// Everything derived from a set of transcripts.
#[derive(Default)]
pub struct Derived {
    obs: Vec<Obs>,
    /// Users that sent each (normalised statement, parameters), answered here or not.
    seen: HashMap<StatementKey, BTreeSet<String>>,
    /// `SHOW ALL` rows by user: (name, setting).
    pub show_all: BTreeMap<String, Vec<(String, String)>>,
    /// `ParameterStatus` of each login scenario: scenario → (name, value) in order.
    pub status: BTreeMap<String, Vec<(String, String)>>,
    session: SessionBits,
    /// The persona's engine answers role switches itself (`roles.switching`), so they are
    /// not recorded as exchanges.
    pub engine_roles: bool,
    /// The persona has `cursors`: cursor statements are not recorded as exchanges.
    pub engine_cursors: bool,
    /// The persona's superusers: their file functions make the server files.
    pub superusers: Vec<String>,
    /// Things that could not be derived.
    pub notes: Vec<String>,
}

/// The statement whose rows are the product's reserved words.
const RESERVED_WORDS_QUERY: &str =
    "SELECT word FROM pg_get_keywords() WHERE catcode = 'R' ORDER BY word";

#[derive(Default)]
struct SessionBits {
    reserved_words: Vec<String>,
    set_tag: Option<String>,
    reset_tag: Option<String>,
    show: Option<ShowSpec>,
    commit_in_failed_tag: Option<String>,
    begin_in_block: Option<ErrorSpec>,
    no_transaction: Option<ErrorSpec>,
    tx_tags: BTreeMap<String, String>,
    /// Notice of each verb outside a block.
    no_tx_by_word: BTreeMap<String, ErrorSpec>,
}

// ---------------------------------------------------------------------------------------------
// Message decoding
// ---------------------------------------------------------------------------------------------

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

fn i16_at(b: &[u8], i: usize) -> Option<i16> {
    u16_at(b, i).map(|v| v as i16)
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *b.get(i)?,
        *b.get(i + 1)?,
        *b.get(i + 2)?,
        *b.get(i + 3)?,
    ]))
}

fn cstr_at(b: &[u8], i: usize) -> Option<(String, usize)> {
    let end = b.get(i..)?.iter().position(|&c| c == 0)? + i;
    Some((
        String::from_utf8_lossy(b.get(i..end)?).into_owned(),
        end + 1,
    ))
}

fn row_description(b: &[u8]) -> Option<Vec<FieldDesc>> {
    let n = u16_at(b, 0)?;
    let mut i = 2;
    let mut out = Vec::new();
    for _ in 0..n {
        let (name, j) = cstr_at(b, i)?;
        out.push(FieldDesc {
            name,
            table_oid: u32_at(b, j)?,
            column: i16_at(b, j + 4)?,
            type_oid: u32_at(b, j + 6)?,
            type_size: i16_at(b, j + 10)?,
            type_modifier: u32_at(b, j + 12)? as i32,
            format: 0,
        });
        i = j + 18;
    }
    Some(out)
}

fn data_row(b: &[u8]) -> Option<Vec<Option<Vec<u8>>>> {
    let n = u16_at(b, 0)?;
    let mut i = 2;
    let mut out = Vec::new();
    for _ in 0..n {
        let len = u32_at(b, i)? as i32;
        i += 4;
        if len < 0 {
            out.push(None);
        } else {
            let l = len as usize;
            out.push(Some(b.get(i..i + l)?.to_vec()));
            i += l;
        }
    }
    Some(out)
}

/// `current_user`, `user` and `session_user` name the session's own roles.
fn template_session_columns(r: &mut ResultSpec) {
    let Some(columns) = &r.columns else { return };
    for (i, c) in columns.iter().enumerate() {
        let var = match (c.type_oid, c.name.as_str()) {
            (19, "current_user" | "user") => "{session.current_user}",
            (19, "session_user") => "{session.session_user}",
            _ => continue,
        };
        for row in &mut r.rows {
            if let Some(cell @ Some(_)) = row.get_mut(i) {
                *cell = Some(ValueSpec::Form(ValueForm::Template(Template::new(var))));
            }
        }
    }
}

/// The condition on the current role: the setting the server reports it by, which follows
/// `SET ROLE` and `SET SESSION AUTHORIZATION`.
fn role_condition(superuser: bool) -> BTreeMap<String, String> {
    let value = if superuser { "on" } else { "off" };
    BTreeMap::from([("is_superuser".to_owned(), value.to_owned())])
}

fn tpl(s: &str) -> Template {
    Template::new(s.replace('{', "{{").replace('}', "}}"))
}

fn error_spec(b: &[u8]) -> ErrorSpec {
    let mut fields = Vec::new();
    let mut i = 0;
    while let Some(&code) = b.get(i) {
        if code == 0 {
            break;
        }
        let Some((v, j)) = cstr_at(b, i + 1) else {
            break;
        };
        fields.push(((code as char).to_string(), tpl(&v)));
        i = j;
    }
    ErrorSpec {
        fields,
        raw_hex: None,
        fatal: false,
        legacy: None,
    }
}

fn sqlstate(b: &[u8]) -> String {
    error_spec(b).sqlstate().unwrap_or_default().to_owned()
}

fn value(v: &[u8]) -> ValueSpec {
    match std::str::from_utf8(v) {
        Ok(s) => ValueSpec::Text(s.to_owned()),
        Err(_) => ValueSpec::Form(ValueForm::Hex(hex::encode(v))),
    }
}

/// A binary cell with its text form, for the integer types.
fn binary_value(oid: u32, v: &[u8]) -> Option<ValueSpec> {
    let text = match (oid, v.len()) {
        (21, 2) => i16::from_be_bytes([v[0], v[1]]).to_string(),
        (23, 4) => i32::from_be_bytes([v[0], v[1], v[2], v[3]]).to_string(),
        (20, 8) => i64::from_be_bytes(v.try_into().ok()?).to_string(),
        _ => return None,
    };
    Some(ValueSpec::Form(ValueForm::Both {
        text,
        binary_hex: hex::encode(v),
    }))
}

fn msg(m: &Message) -> (u8, Vec<u8>) {
    (
        unescape(&m.tag).first().copied().unwrap_or(0),
        unescape(&m.body),
    )
}

fn retag(tag: &str, rows: usize) -> String {
    match tag.rsplit_once(' ') {
        Some((head, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => {
            format!("{head} {rows}")
        }
        _ => tag.to_owned(),
    }
}

fn words(q: &str) -> Vec<String> {
    tokenize(q.as_bytes(), &D, 64)
        .tokens
        .into_iter()
        .map(|t| t.value)
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Walking transcripts
// ---------------------------------------------------------------------------------------------

struct PStmt {
    query: String,
    ptypes: Option<Vec<u32>>,
    cols: Option<Vec<FieldDesc>>,
}

struct PPortal {
    stmt: String,
    params: Vec<Option<String>>,
    formats: Vec<i16>,
    cols: Option<Vec<FieldDesc>>,
    rows: Vec<Vec<Option<ValueSpec>>>,
    notices: Vec<ErrorSpec>,
    suspended: bool,
}

struct Walk<'a> {
    d: &'a mut Derived,
    scenario: String,
    user: Option<String>,
    database: String,
    connection: Option<ConnectionKind>,
    logged_in: bool,
    tx: u8,
    stmts: HashMap<String, PStmt>,
    portals: HashMap<String, PPortal>,
}

impl Derived {
    /// Adds the observations of one scenario's normalised transcript.
    pub fn add(&mut self, sc: &Scenario, t: &Transcript) {
        let mut by_step: BTreeMap<usize, Vec<&Reply>> = BTreeMap::new();
        for r in &t.replies {
            by_step.entry(r.step).or_default().push(r);
        }
        let mut w = Walk {
            d: self,
            scenario: sc.id.clone(),
            user: None,
            database: String::new(),
            connection: None,
            logged_in: false,
            tx: b'I',
            stmts: HashMap::new(),
            portals: HashMap::new(),
        };
        let mut pending: Vec<&Step> = Vec::new();
        for (i, step) in sc.steps.iter().enumerate() {
            match step {
                Step::Login(l) => {
                    w.user = Some(l.user.clone());
                    w.database = l.database.clone();
                    w.connection = None;
                    for r in by_step.get(&i).into_iter().flatten() {
                        w.status(r);
                    }
                    pending.clear();
                }
                Step::Startup(s) => {
                    let param = |name: &str| {
                        s.params
                            .iter()
                            .find(|(k, _)| k == name)
                            .map(|(_, v)| v.clone())
                    };
                    w.user = param("user");
                    w.connection = match param("replication").as_deref() {
                        Some("database") => Some(ConnectionKind::Logical),
                        Some("true" | "on" | "yes" | "1") => Some(ConnectionKind::Physical),
                        _ => None,
                    };
                    w.database = param("database")
                        .or_else(|| w.user.clone())
                        .unwrap_or_default();
                    pending.clear();
                }
                Step::Scram(_) => pending.clear(),
                Step::SleepMs(_) => {}
                Step::Recv(_) => {
                    for r in by_step.get(&i).into_iter().flatten() {
                        w.reply(&pending, r);
                    }
                    pending.clear();
                }
                other => pending.push(other),
            }
        }
    }
}

impl Walk<'_> {
    fn user(&self) -> String {
        self.user.clone().unwrap_or_default()
    }

    /// Login replies: authentication outcome and `ParameterStatus`.
    fn status(&mut self, r: &Reply) {
        for m in &r.messages {
            let (tag, body) = msg(m);
            match tag {
                b'R' if body.get(..4) == Some(&[0, 0, 0, 0]) => self.logged_in = true,
                b'S' => {
                    if let (Some((n, j)), true) = (cstr_at(&body, 0), true)
                        && let Some((v, _)) = cstr_at(&body, j)
                    {
                        self.d
                            .status
                            .entry(self.scenario.clone())
                            .or_default()
                            .push((n, v));
                    }
                }
                b'Z' => self.tx = body.first().copied().unwrap_or(b'I'),
                _ => {}
            }
        }
    }

    fn reply(&mut self, pending: &[&Step], r: &Reply) {
        let before = self.tx;
        if pending.is_empty() {
            self.status(r);
            return;
        }
        for m in &r.messages {
            let (tag, body) = msg(m);
            if tag == b'Z' {
                self.tx = body.first().copied().unwrap_or(b'I');
            }
        }
        if !self.logged_in {
            return;
        }
        if let [Step::Query(q)] = pending {
            self.query(q, r, before);
        } else if pending.iter().any(|s| {
            matches!(
                s,
                Step::Parse { .. }
                    | Step::Bind { .. }
                    | Step::Describe { .. }
                    | Step::Execute { .. }
            )
        }) {
            self.extended(pending, r, before);
        }
    }

    fn query(&mut self, q: &str, r: &Reply, before: u8) {
        let trimmed = q.trim();
        if trimmed.is_empty() || trimmed == ";" {
            return;
        }
        let w = words(q);
        let in_failed = before == b'E'
            && !matches!(
                w.first().map(String::as_str),
                Some("begin" | "commit" | "rollback" | "start" | "end" | "abort")
            );
        if in_failed {
            return;
        }
        let key = (
            normalize_text(trimmed.trim_end_matches(';').trim(), &D, false, 10_000),
            None,
        );
        let user = self.user();
        self.d.seen.entry(key).or_default().insert(user);
        let first = w.first().map(String::as_str).unwrap_or_default();
        let second = w.get(1).map(String::as_str).unwrap_or_default();
        let error = r
            .messages
            .iter()
            .map(msg)
            .find(|(t, _)| *t == b'E')
            .map(|(_, b)| b);
        let tag = r
            .messages
            .iter()
            .map(msg)
            .find(|(t, _)| *t == b'C')
            .and_then(|(_, b)| cstr_at(&b, 0).map(|x| x.0));
        let notice = r
            .messages
            .iter()
            .map(msg)
            .find(|(t, _)| *t == b'N')
            .map(|(_, b)| error_spec(&b));
        let s = &mut self.d.session;
        if trimmed == RESERVED_WORDS_QUERY {
            s.reserved_words = r
                .messages
                .iter()
                .map(msg)
                .filter(|(t, _)| *t == b'D')
                .filter_map(|(_, b)| data_row(&b)?.into_iter().next().flatten())
                .map(|w| String::from_utf8_lossy(&w).into_owned())
                .collect();
        }
        if self.d.engine_cursors && rsh_proto_postgres::is_cursor_view(q) {
            return;
        }
        match first {
            "declare" | "fetch" | "move" | "close" if self.d.engine_cursors => return,
            "begin" | "commit" | "rollback" | "start" | "end" | "abort" => {
                if let Some(t) = &tag {
                    match (first, before) {
                        ("commit", b'E') => s.commit_in_failed_tag = Some(t.clone()),
                        ("begin", b'T') => {
                            s.begin_in_block = notice;
                        }
                        ("rollback" | "commit" | "end" | "abort", b'I') => {
                            if let Some(n) = &notice {
                                s.no_tx_by_word.insert(first.to_owned(), n.clone());
                            }
                            if first == "rollback" || s.no_transaction.is_none() {
                                s.no_transaction = notice;
                            }
                            s.tx_tags.insert(first.to_owned(), t.clone());
                        }
                        _ => {
                            s.tx_tags.insert(first.to_owned(), t.clone());
                        }
                    }
                }
                return;
            }
            "reset" => {
                if error.is_none() {
                    s.reset_tag = tag;
                }
                return;
            }
            "set" => {
                let role = second == "role"
                    || (second == "session" && w.get(2).is_some_and(|x| x == "authorization"))
                    || second == "session_authorization";
                // Role switches are recorded as exchanges (success and refusal by role);
                // other SETs come from the persona's settings.
                if !role {
                    if error.is_none() {
                        s.set_tag = tag;
                    }
                    return;
                }
                if self.d.engine_roles {
                    return;
                }
            }
            "show" if second != "all" => {
                if error.is_none() {
                    if let Some((_, b)) = r.messages.iter().map(msg).find(|(t, _)| *t == b'T')
                        && let Some(c) = row_description(&b).and_then(|c| c.into_iter().next())
                    {
                        s.show = Some(ShowSpec {
                            type_oid: c.type_oid,
                            type_size: c.type_size,
                            type_modifier: c.type_modifier,
                            tag: tag.clone().unwrap_or_default(),
                            column_name: ShowColumnName::Canonical,
                        });
                    }
                    return;
                }
                // Unknown setting, and settings only superusers may examine
                // (`show_error`, from the users' `SHOW ALL`).
                if matches!(
                    error.as_deref().map(sqlstate).as_deref(),
                    Some("42704" | "42501")
                ) {
                    return;
                }
            }
            _ => {}
        }
        if error.as_deref().is_some_and(|e| engine_answers(trimmed, e)) {
            return;
        }
        let show_all = first == "show" && second == "all";
        let Some(mut result) = self.result(&r.messages, &unescape(&r.rest)) else {
            self.d
                .notes
                .push(format!("{}: no result for `{q}`", self.scenario));
            return;
        };
        if show_all {
            let mut seen = Vec::new();
            for row in &mut result.rows {
                if let (Some(Some(ValueSpec::Text(n))), Some(Some(ValueSpec::Text(v)))) =
                    (row.first(), row.get(1))
                {
                    seen.push((n.clone(), v.clone()));
                }
                if let Some(Some(ValueSpec::Text(n))) = row.first().cloned()
                    && let Some(cell) = row.get_mut(1)
                {
                    *cell = Some(ValueSpec::Form(ValueForm::Template(Template::new(
                        format!("{{setting.{n}}}"),
                    ))));
                }
            }
            self.d.show_all.insert(self.user(), seen);
        }
        let user = self.user();
        let database = self.database.clone();
        self.d.obs.push(Obs {
            user,
            database,
            in_block: before == b'T',
            connection: self.connection,
            query: trimmed.trim_end_matches(';').trim().to_owned(),
            params: None,
            param_types: None,
            result,
        });
    }

    /// A simple-query result.
    fn result(&self, msgs: &[Message], rest: &[u8]) -> Option<ResultSpec> {
        let mut r = ResultSpec::default();
        let mut any = false;
        let mut copy_out: Option<CopyOutSpec> = None;
        let mut all: Vec<(u8, Vec<u8>)> = msgs.iter().map(msg).collect();
        if rest.first() != Some(&b'G') {
            all.extend(split_raw(rest));
        }
        for (tag, body) in all {
            any = true;
            match tag {
                b'N' => {
                    r.notices_after_description |= r.columns.is_some() && r.rows.is_empty();
                    r.notices.push(error_spec(&body));
                }
                b'T' => r.columns = row_description(&body),
                b'D' => r.rows.push(
                    data_row(&body)?
                        .iter()
                        .map(|c| c.as_deref().map(value))
                        .collect(),
                ),
                b'C' => {
                    let t = cstr_at(&body, 0)?.0;
                    match &mut copy_out {
                        Some(c) => c.tag = tpl(&t),
                        None => r.tag = Some(tpl(&t)),
                    }
                }
                b'I' => r.empty_query = true,
                b'E' => r.error = Some(ErrorRef::Inline(error_spec(&body))),
                b'H' => {
                    let n = u16_at(&body, 1)?;
                    copy_out = Some(CopyOutSpec {
                        format: *body.first()?,
                        columns: (0..n)
                            .map(|k| i16_at(&body, 3 + 2 * usize::from(k)))
                            .collect::<Option<Vec<_>>>()?,
                        data: Vec::new(),
                        tag: Template::default(),
                    });
                }
                b'd' => {
                    if let Some(c) = &mut copy_out {
                        c.data.push(value(&body));
                    }
                }
                // A setting the statement changed (`set_config`): replayed as an effect.
                b'S' => {
                    let (name, next) = cstr_at(&body, 0)?;
                    let (value, _) = cstr_at(&body, next)?;
                    r.effects.push(EffectSpec::Set([(name, value)].into()));
                }
                b'c' | b'Z' | b'K' => {}
                _ => any = false,
            }
        }
        if rest.first() == Some(&b'G') {
            let body = rest.get(5..)?;
            let n = u16_at(body, 1)?;
            r.copy_in = Some(CopyInSpec {
                format: *body.first()?,
                columns: (0..n)
                    .map(|k| i16_at(body, 3 + 2 * usize::from(k)))
                    .collect::<Option<Vec<_>>>()?,
                tag_prefix: "COPY ".to_owned(),
            });
            return Some(r);
        }
        r.copy_out = copy_out;
        (any && (r.tag.is_some() || r.empty_query || r.error.is_some() || r.copy_out.is_some()))
            .then_some(r)
    }

    fn extended(&mut self, pending: &[&Step], r: &Reply, before: u8) {
        let msgs: Vec<(u8, Vec<u8>)> = r.messages.iter().map(msg).collect();
        let mut k = 0usize;
        let mut failed = false;
        let user = self.user();
        let (database, in_block) = (self.database.clone(), before == b'T');
        for step in pending {
            if failed && !matches!(step, Step::Sync) {
                continue;
            }
            match step {
                Step::Parse { name, query, .. } => match msgs.get(k) {
                    Some((b'1', _)) => {
                        k += 1;
                        self.stmts.insert(
                            name.clone(),
                            PStmt {
                                query: query.clone(),
                                ptypes: None,
                                cols: None,
                            },
                        );
                    }
                    Some((b'E', b)) => {
                        k += 1;
                        failed = true;
                        let toks = tokenize(query.as_bytes(), &D, 10_000);
                        let multi = split_statements(query.as_bytes(), &toks, &D).len() > 1;
                        if !multi
                            && !PERSONA_EXT_ERRORS.contains(&sqlstate(b).as_str())
                            && !engine_answers(query, b)
                        {
                            self.d.obs.push(Obs {
                                user: user.clone(),
                                database: database.clone(),
                                in_block,
                                connection: self.connection,
                                query: query.trim().to_owned(),
                                params: None,
                                param_types: None,
                                result: ResultSpec {
                                    error: Some(ErrorRef::Inline(error_spec(b))),
                                    ..ResultSpec::default()
                                },
                            });
                        }
                    }
                    _ => return self.lost("parse"),
                },
                Step::Describe { kind, name } => {
                    let statement = kind.starts_with('S');
                    if statement {
                        match msgs.get(k) {
                            Some((b't', b)) => {
                                k += 1;
                                let n = u16_at(b, 0).unwrap_or(0);
                                let types: Vec<u32> = (0..n)
                                    .filter_map(|j| u32_at(b, 2 + 4 * usize::from(j)))
                                    .collect();
                                if let Some(s) = self.stmts.get_mut(name) {
                                    s.ptypes = Some(types);
                                }
                            }
                            Some((b'E', _)) => {
                                k += 1;
                                failed = true;
                                continue;
                            }
                            _ => return self.lost("describe S"),
                        }
                    }
                    let cols = match msgs.get(k) {
                        Some((b'T', b)) => row_description(b).map(|c| {
                            c.into_iter()
                                .map(|f| FieldDesc { format: 0, ..f })
                                .collect::<Vec<_>>()
                        }),
                        Some((b'n', _)) => None,
                        Some((b'E', _)) => {
                            k += 1;
                            failed = true;
                            continue;
                        }
                        _ => return self.lost("describe"),
                    };
                    k += 1;
                    if statement {
                        if let Some(s) = self.stmts.get_mut(name) {
                            s.cols = cols;
                        }
                    } else if let Some(p) = self.portals.get_mut(name) {
                        p.cols = cols;
                    }
                }
                Step::Bind {
                    portal,
                    statement,
                    params,
                    result_formats,
                    ..
                } => match msgs.get(k) {
                    Some((b'2', _)) => {
                        k += 1;
                        let cols = self.stmts.get(statement).and_then(|s| s.cols.clone());
                        self.portals.insert(
                            portal.clone(),
                            PPortal {
                                stmt: statement.clone(),
                                params: params.clone(),
                                formats: result_formats.clone(),
                                cols,
                                rows: Vec::new(),
                                notices: Vec::new(),
                                suspended: false,
                            },
                        );
                    }
                    Some((b'E', _)) => {
                        k += 1;
                        failed = true;
                    }
                    _ => return self.lost("bind"),
                },
                Step::Execute { portal, .. } => {
                    let Some(p) = self.portals.get_mut(portal) else {
                        // Missing portal: a persona error.
                        if matches!(msgs.get(k), Some((b'E', _))) {
                            k += 1;
                            failed = true;
                        }
                        continue;
                    };
                    let fmt = |i: usize| match p.formats.len() {
                        0 => 0,
                        1 => p.formats.first().copied().unwrap_or(0),
                        _ => p.formats.get(i).copied().unwrap_or(0),
                    };
                    // The engine's own cursors answer these, whatever the reference said.
                    let skip = self.d.engine_cursors
                        && self.stmts.get(&p.stmt).is_some_and(|s| {
                            words(&s.query).first().is_some_and(|w| {
                                ["declare", "fetch", "move", "close"].contains(&w.as_str())
                            })
                        });
                    let mut done: Option<ResultSpec> = None;
                    loop {
                        let Some((tag, b)) = msgs.get(k) else {
                            return self.lost("execute");
                        };
                        k += 1;
                        match tag {
                            b'D' if skip => {}
                            b'D' => {
                                let Some(cells) = data_row(b) else {
                                    return self.lost("data row");
                                };
                                let mut row = Vec::new();
                                for (i, c) in cells.iter().enumerate() {
                                    let v = match c {
                                        None => None,
                                        Some(v) if fmt(i) == 1 => {
                                            let oid = p
                                                .cols
                                                .as_ref()
                                                .and_then(|c| c.get(i))
                                                .map(|c| c.type_oid)
                                                .unwrap_or(0);
                                            match binary_value(oid, v) {
                                                Some(x) => Some(x),
                                                None => return self.lost("binary cell"),
                                            }
                                        }
                                        Some(v) => Some(value(v)),
                                    };
                                    row.push(v);
                                }
                                p.rows.push(row);
                            }
                            b'N' => p.notices.push(error_spec(b)),
                            b's' => {
                                p.suspended = true;
                                break;
                            }
                            b'C' => {
                                let t = cstr_at(b, 0).map(|x| x.0).unwrap_or_default();
                                let rows = std::mem::take(&mut p.rows);
                                let t = if p.suspended {
                                    retag(&t, rows.len())
                                } else {
                                    t
                                };
                                done = Some(ResultSpec {
                                    notices: std::mem::take(&mut p.notices),
                                    columns: p.cols.clone(),
                                    rows,
                                    tag: Some(tpl(&t)),
                                    ..ResultSpec::default()
                                });
                                break;
                            }
                            b'I' => break,
                            b'E' => {
                                failed = true;
                                let sent = self.stmts.get(&p.stmt).map(|s| s.query.as_str());
                                if !PERSONA_EXT_ERRORS.contains(&sqlstate(b).as_str())
                                    && !sent.is_some_and(|q| engine_answers(q, b))
                                {
                                    done = Some(ResultSpec {
                                        notices: std::mem::take(&mut p.notices),
                                        columns: p.cols.clone(),
                                        rows: std::mem::take(&mut p.rows),
                                        error: Some(ErrorRef::Inline(error_spec(b))),
                                        ..ResultSpec::default()
                                    });
                                }
                                break;
                            }
                            _ => return self.lost("execute reply"),
                        }
                    }
                    if let Some(result) = done.filter(|_| !skip) {
                        let (stmt_name, params) = (p.stmt.clone(), p.params.clone());
                        let Some(s) = self.stmts.get(&stmt_name) else {
                            continue;
                        };
                        if result.columns.is_none() && !result.rows.is_empty() {
                            self.d.notes.push(format!(
                                "{}: rows without a description for `{}`",
                                self.scenario, s.query
                            ));
                            continue;
                        }
                        self.d.obs.push(Obs {
                            user: user.clone(),
                            database: database.clone(),
                            in_block,
                            connection: self.connection,
                            query: s.query.trim().to_owned(),
                            params: (!params.is_empty()).then_some(params),
                            param_types: s.ptypes.clone(),
                            result,
                        });
                    }
                }
                Step::Close { .. } => {
                    if matches!(msgs.get(k), Some((b'3', _))) {
                        k += 1;
                    }
                }
                Step::Sync => {
                    failed = false;
                    if matches!(msgs.get(k), Some((b'Z', _))) {
                        k += 1;
                    }
                }
                _ => {}
            }
        }
    }

    fn lost(&mut self, what: &str) {
        self.d.notes.push(format!(
            "{}: reply does not follow the requests ({what})",
            self.scenario
        ));
    }
}

// ---------------------------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------------------------

fn same_but_for_settings(a: &ResultSpec, b: &ResultSpec) -> bool {
    let strip = |r: &ResultSpec| ResultSpec {
        effects: Vec::new(),
        ..r.clone()
    };
    strip(a) == strip(b)
}

/// Which error of a file function `spec` is.
fn file_error(function: FileFunction, spec: &ErrorSpec) -> Option<FileError> {
    let message = spec
        .fields
        .iter()
        .find(|(c, _)| c == "M")
        .map(|(_, v)| v.as_str())?;
    if message == "requested length cannot be negative" {
        return Some(FileError::NegativeLength);
    }
    if message == "requested length too large" {
        return Some(FileError::LengthTooLarge);
    }
    let ends = |s: &str| message.ends_with(s);
    let read = matches!(
        function,
        FileFunction::PgReadFile | FileFunction::PgReadBinaryFile
    );
    let (missing, denied, not_directory, directory) = if read {
        (
            FileError::ReadMissing,
            FileError::ReadDenied,
            Some(FileError::ReadNotDirectory),
            Some(FileError::ReadDirectory),
        )
    } else if function == FileFunction::PgLsDir {
        (
            FileError::ListMissing,
            FileError::ListDenied,
            Some(FileError::ListNotDirectory),
            None,
        )
    } else {
        (
            FileError::ImportMissing,
            FileError::ImportDenied,
            None,
            Some(FileError::ImportDirectory),
        )
    };
    if !message.starts_with("could not ") {
        None
    } else if ends(": No such file or directory") {
        Some(missing)
    } else if ends(": Permission denied") {
        Some(denied)
    } else if ends(": Not a directory") {
        not_directory
    } else if ends(": Is a directory") {
        directory
    } else {
        None
    }
}

/// The server files' answer is the recorded one.
fn same_answer(answer: &FileAnswer, recorded: &ResultSpec) -> bool {
    match (answer, &recorded.error) {
        (FileAnswer::Error(fields), Some(ErrorRef::Inline(spec))) => {
            fields.len() == spec.fields.len()
                && fields.iter().zip(&spec.fields).all(|((c, v), (rc, rv))| {
                    rc.as_bytes().first() == Some(c)
                        && rv.as_str().replace("{{", "{").replace("}}", "}") == *v
                })
        }
        (FileAnswer::Rows(rows), None) => {
            rows.len() == recorded.rows.len()
                && rows.iter().zip(&recorded.rows).all(|(row, recorded)| {
                    let recorded = recorded.first().and_then(Option::as_ref);
                    match (row, recorded) {
                        (None, None) => true,
                        (Some((text, _)), Some(ValueSpec::Text(t))) => t.as_bytes() == text,
                        (Some((text, _)), Some(ValueSpec::Form(ValueForm::Hex(h)))) => {
                            hex::decode(h).is_ok_and(|b| b == *text)
                        }
                        _ => false,
                    }
                })
        }
        _ => false,
    }
}

fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 40 {
            break;
        }
    }
    out.trim_matches('-').to_owned()
}

impl Derived {
    /// The server's files, from what superusers' calls of the file functions returned. The
    /// observations this answers are taken out of the exchanges.
    fn server_files(&mut self) -> Option<ServerFiles> {
        let base = self
            .show_all
            .values()
            .flatten()
            .find(|(n, _)| n == "data_directory")?
            .1
            .clone();
        let calls: Vec<(usize, FileCall)> = self
            .obs
            .iter()
            .enumerate()
            .filter(|(_, o)| o.connection.is_none() && o.params.is_none())
            .filter(|(_, o)| self.superusers.contains(&o.user))
            .filter_map(|(i, o)| {
                let toks = tokenize(o.query.as_bytes(), &D, 10_000);
                Some((i, parse_call(&toks.tokens)?))
            })
            .collect();
        let mut files = ServerFiles {
            tag_prefix: "SELECT ".to_owned(),
            ..ServerFiles::default()
        };
        // Listings without `.` and `..`, used where no full one was recorded.
        let mut plain: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (i, call) in &calls {
            let Some(o) = self.obs.get(*i) else { continue };
            let Some(Arg::Text(path)) = call.args.first() else {
                continue;
            };
            let shown = canonical_path(path);
            let absolute = if shown.starts_with('/') || shown.is_empty() {
                shown.clone()
            } else {
                canonical_path(&format!("{base}/{shown}"))
            };
            if let Some(ErrorRef::Inline(spec)) = &o.result.error {
                let Some(case) = file_error(call.function, spec) else {
                    continue;
                };
                // The boundary is below the smallest length refused.
                if case == FileError::LengthTooLarge
                    && let Some(Arg::Integer(n)) = call.args.get(2)
                {
                    let max = n.saturating_sub(1);
                    files.max_length = Some(files.max_length.map_or(max, |m| m.min(max)));
                }
                match case {
                    FileError::ReadDirectory | FileError::ImportDirectory => {
                        files.subdirectories.insert(absolute);
                    }
                    FileError::ReadDenied | FileError::ListDenied | FileError::ImportDenied => {
                        files.unreadable.insert(absolute);
                    }
                    _ => {}
                }
                if !shown.is_empty() || case == FileError::NegativeLength {
                    files.errors.entry(case).or_insert_with(|| {
                        spec.fields
                            .iter()
                            .map(|(code, v)| {
                                let v = v.as_str().replace("{{", "{").replace("}}", "}");
                                let named = format!("\"{shown}\"");
                                let v = if shown.is_empty() {
                                    v
                                } else {
                                    v.replace(&named, "\"{path}\"")
                                };
                                (code.clone(), v)
                            })
                            .collect()
                    });
                }
                continue;
            }
            if o.result.error.is_some() {
                continue;
            }
            let Some([column]) = o.result.columns.as_deref() else {
                continue;
            };
            files.columns.entry(call.function).or_insert(ColumnType {
                type_oid: column.type_oid,
                type_size: column.type_size,
            });
            let texts: Vec<Option<String>> = o
                .result
                .rows
                .iter()
                .map(|r| match r.first() {
                    Some(Some(ValueSpec::Text(t))) => Some(t.clone()),
                    _ => None,
                })
                .collect();
            let whole = matches!(call.args.get(1..), Some([] | [Arg::Bool(_)]));
            match (call.function, texts.first()) {
                (FileFunction::PgReadFile, Some(Some(text))) if whole => {
                    files
                        .files
                        .entry(absolute)
                        .or_insert_with(|| FileContent::Text(text.clone()));
                }
                (FileFunction::PgReadBinaryFile, Some(Some(text))) if whole => {
                    if let Some(digits) = text.strip_prefix("\\x")
                        && let Ok(bytes) = hex::decode(digits)
                    {
                        files.files.entry(absolute).or_insert_with(|| {
                            String::from_utf8(bytes).map_or_else(
                                |e| FileContent::Hex {
                                    hex: hex::encode(e.as_bytes()),
                                },
                                FileContent::Text,
                            )
                        });
                    }
                }
                // With `missing_ok`, no rows say nothing about the directory.
                (FileFunction::PgLsDir, _)
                    if !matches!(call.args.get(1..), Some([Arg::Bool(true), _]))
                        || !texts.is_empty() =>
                {
                    let names: Vec<String> = texts.iter().flatten().cloned().collect();
                    if names.len() != texts.len() {
                        continue;
                    }
                    if matches!(call.args.get(1..), Some([_, Arg::Bool(true)])) {
                        files.directories.entry(absolute).or_insert(names);
                    } else {
                        plain.entry(absolute).or_insert(names);
                    }
                }
                (FileFunction::LoImport, Some(Some(oid)))
                    if call.args.len() == 1 && files.lo_import_oid.is_none() =>
                {
                    files.lo_import_oid = oid.parse().ok();
                }
                _ => {}
            }
        }
        for (path, names) in plain {
            files.directories.entry(path).or_insert(names);
        }
        files
            .subdirectories
            .retain(|d| !files.directories.contains_key(d));
        let mut claimed = BTreeSet::new();
        for (i, call) in &calls {
            let Some(o) = self.obs.get(*i) else { continue };
            let Some(answer) = files.answer(call, &base, false) else {
                continue;
            };
            let column_agrees = o
                .result
                .columns
                .as_ref()
                .and_then(|c| c.first())
                .is_some_and(|c| c.name == call.column);
            if column_agrees && same_answer(&answer, &o.result) {
                claimed.insert(*i);
            } else {
                self.notes.push(format!(
                    "`{}` of {} is answered differently by the server files; kept as recorded",
                    o.query, o.user
                ));
            }
        }
        let mut i = 0usize;
        self.obs.retain(|_| {
            i += 1;
            !claimed.contains(&(i - 1))
        });
        (!files.columns.is_empty()).then_some(files)
    }

    /// The conditions under which an answer seen in `contexts` is given.
    fn condition(&self, contexts: &[Context], spread: &Spread) -> Condition {
        let dbs: BTreeSet<String> = contexts.iter().map(|c| c.1.clone()).collect();
        let tx: BTreeSet<bool> = contexts.iter().map(|c| c.2).collect();
        let kinds: BTreeSet<u8> = contexts.iter().map(|c| c.3).collect();
        // Roles differ by the superuser attribute, which every account of a deployment has or
        // lacks. An answer only one of the two kinds of role was seen to get is for that kind
        // alone: the other is then a miss, or has its own answer. (Replication connections are
        // open only to roles that may replicate.)
        let classes: BTreeSet<bool> = contexts
            .iter()
            .map(|c| self.superusers.contains(&c.0))
            .collect();
        Condition {
            role: (classes.len() == 1 && kinds.contains(&0)).then(|| classes.contains(&true)),
            // A database or block condition only where the reference's answers differ.
            databases: (spread.differ && dbs != spread.databases).then_some(dbs),
            block: (spread.differ && tx != spread.blocks).then(|| tx.contains(&true)),
            // Only replication connections asked, or their answers differ.
            connections: (!kinds.contains(&0) || (spread.differ && kinds != spread.connections))
                .then_some(kinds),
        }
    }

    fn holds(&self, condition: &Condition, context: &Context) -> bool {
        let (user, database, in_block, kind) = context;
        condition
            .role
            .is_none_or(|r| r == self.superusers.contains(user))
            && condition
                .databases
                .as_ref()
                .is_none_or(|d| d.contains(database))
            && condition.block.is_none_or(|b| b == *in_block)
            && condition
                .connections
                .as_ref()
                .is_none_or(|k| k.contains(kind))
    }

    /// The exchanges to write for the answers to one statement: which variant, the contexts it
    /// covers and its conditions. A condition is a product (role, database, block), and the
    /// contexts of one answer need not be one: a part whose condition would also hold where
    /// another answer was seen is split until none does, so that the order of the exchanges
    /// does not matter.
    fn parts(
        &self,
        variants: &[Variant],
        spread: &Spread,
    ) -> Vec<(usize, Vec<Context>, Condition)> {
        type Key = fn(&Context, &[String]) -> String;
        let by: [Key; 4] = [
            |c, superusers| superusers.contains(&c.0).to_string(),
            |c, _| c.1.clone(),
            |c, _| c.2.to_string(),
            |c, _| c.3.to_string(),
        ];
        let mut done = Vec::new();
        for (vi, (_, _, contexts, _)) in variants.iter().enumerate() {
            let mut parts: Vec<(Vec<Context>, usize)> = vec![(contexts.clone(), 0)];
            while let Some((part, next)) = parts.pop() {
                let condition = self.condition(&part, spread);
                let covers_another = variants
                    .iter()
                    .enumerate()
                    .filter(|(other, _)| *other != vi)
                    .any(|(_, v)| v.2.iter().any(|c| self.holds(&condition, c)));
                match by.get(next) {
                    Some(key) if covers_another => {
                        let mut split: BTreeMap<String, Vec<Context>> = BTreeMap::new();
                        for c in part {
                            split.entry(key(&c, &self.superusers)).or_default().push(c);
                        }
                        // Popped last first: push them in reverse to keep their order.
                        parts.extend(split.into_values().rev().map(|p| (p, next + 1)));
                    }
                    _ => done.push((vi, part, condition)),
                }
            }
        }
        done
    }

    /// The exchange descriptor.
    pub fn exchanges(&mut self) -> Exchanges {
        let server_files = self.server_files();
        // Group by (normalised statement, parameters), keeping first-seen order.
        let mut order: Vec<StatementKey> = Vec::new();
        let mut groups: HashMap<StatementKey, Vec<Obs>> = HashMap::new();
        for o in &self.obs {
            let key = (
                normalize_text(&o.query, &D, false, 10_000),
                o.params.clone(),
            );
            if !groups.contains_key(&key) {
                order.push(key.clone());
            }
            let mut o = o.clone();
            template_session_columns(&mut o.result);
            groups.entry(key).or_default().push(o);
        }
        let mut exchanges = Vec::new();
        for key in order {
            let Some(list) = groups.get(&key) else {
                continue;
            };
            // Variants: (result, param types) → where it was answered so.
            let mut variants: Vec<Variant> = Vec::new();
            let mut by_context: BTreeMap<Context, usize> = BTreeMap::new();
            for o in list {
                // A `ParameterStatus` appears only when a value changes: the same statement
                // sent again shows none, with the same answer otherwise.
                if let Some(v) = variants
                    .iter_mut()
                    .find(|v| same_but_for_settings(&v.0, &o.result))
                    && v.0.effects.is_empty()
                {
                    v.0.effects = o.result.effects.clone();
                }
                let mut o = o.clone();
                if let Some(v) = variants
                    .iter()
                    .find(|v| same_but_for_settings(&v.0, &o.result))
                {
                    o.result.effects = v.0.effects.clone();
                }
                let o = &o;
                let context = (
                    o.user.clone(),
                    o.database.clone(),
                    o.in_block,
                    kind(o.connection),
                );
                if let Some(&vi) = by_context.get(&context) {
                    if let Some(v) = variants.get_mut(vi)
                        && (v.0 != o.result || (v.1.is_none() && o.param_types.is_some()))
                    {
                        if v.1.is_none() {
                            v.1 = o.param_types.clone();
                        }
                        if v.0 != o.result {
                            self.notes.push(format!(
                                "`{}` answered differently in two scenarios for {}@{}; first kept",
                                o.query, o.user, o.database
                            ));
                        }
                    }
                    continue;
                }
                match variants.iter().position(|v| {
                    v.0 == o.result
                        && (v.1 == o.param_types || o.param_types.is_none() || v.1.is_none())
                }) {
                    Some(i) => {
                        if let Some(v) = variants.get_mut(i) {
                            v.2.push(context.clone());
                            if v.1.is_none() {
                                v.1 = o.param_types.clone();
                            }
                        }
                        by_context.insert(context, i);
                    }
                    None => {
                        by_context.insert(context.clone(), variants.len());
                        variants.push((
                            o.result.clone(),
                            o.param_types.clone(),
                            vec![context],
                            o.query.clone(),
                        ));
                    }
                }
            }
            let databases: BTreeSet<String> = list.iter().map(|o| o.database.clone()).collect();
            let blocks: BTreeSet<bool> = list.iter().map(|o| o.in_block).collect();
            let connections: BTreeSet<u8> = list.iter().map(|o| kind(o.connection)).collect();
            let count = variants.len();
            let spread = Spread {
                databases,
                blocks,
                connections,
                differ: count > 1,
            };
            let parts = self.parts(&variants, &spread);
            for (vi, _, condition) in parts {
                let Some((result, param_types, _, query)) = variants.get(vi).cloned() else {
                    continue;
                };
                let Condition {
                    role: when_role,
                    databases: when_db,
                    block: when_tx,
                    connections: when_conn,
                } = condition;
                let mut suffix = String::new();
                if let Some(superuser) = when_role {
                    suffix.push_str(if superuser { "-superuser" } else { "-ordinary" });
                }
                if let Some(dbs) = &when_db {
                    let list: Vec<&str> = dbs.iter().map(String::as_str).collect();
                    suffix.push_str(&format!("-in-{}", list.join("-")));
                }
                if let Some(kinds) = &when_conn {
                    for k in kinds {
                        suffix.push_str(["-normal", "-logical", "-physical"][usize::from(*k)]);
                    }
                }
                if let Some(in_block) = when_tx {
                    suffix.push_str(if in_block { "-block" } else { "-idle" });
                }
                let id = format!("{:03}-{}{suffix}", exchanges.len() + 1, slug(&key.0));
                exchanges.push(Exchange {
                    id,
                    rule: MatchRule::Normalized(query),
                    when: When {
                        settings: when_role.map(role_condition).unwrap_or_default(),
                        database: when_db.map(|dbs| dbs.into_iter().collect()),
                        connection: when_conn.map(|kinds| {
                            kinds
                                .iter()
                                .map(|k| match k {
                                    1 => ConnectionKind::Logical,
                                    2 => ConnectionKind::Physical,
                                    _ => ConnectionKind::Normal,
                                })
                                .collect()
                        }),
                        transaction: when_tx.map(|in_block| {
                            vec![if in_block {
                                TxStatus::InBlock
                            } else {
                                TxStatus::Idle
                            }]
                        }),
                        params: key.1.clone(),
                        ..When::default()
                    },
                    param_types,
                    results: vec![result],
                });
            }
        }
        let s = &self.session;
        let mut transactions = Vec::new();
        for (words, kind) in [
            (&["begin"][..], TxKind::Begin),
            (&["start", "transaction"][..], TxKind::Begin),
            (&["commit"][..], TxKind::Commit),
            (&["end"][..], TxKind::Commit),
            (&["rollback"][..], TxKind::Rollback),
            (&["abort"][..], TxKind::Rollback),
        ] {
            if let Some(tag) = words.first().and_then(|w| s.tx_tags.get(*w)) {
                let notice = words.first().and_then(|w| s.no_tx_by_word.get(*w)).cloned();
                transactions.push(TxRule {
                    words: words.iter().map(|w| (*w).to_owned()).collect(),
                    kind,
                    tag: tag.clone(),
                    no_transaction_notice: notice.filter(|n| Some(n) != s.no_transaction.as_ref()),
                });
            }
        }
        Exchanges {
            format: "rsh-pg-exchanges/1".to_owned(),
            default_param_type: 25,
            max_rows: 10_000,
            session: SessionRules {
                set_tag: s.set_tag.clone().unwrap_or_default(),
                reset_tag: s.reset_tag.clone().unwrap_or_default(),
                show: s.show.clone().unwrap_or(ShowSpec {
                    type_oid: 25,
                    type_size: -1,
                    type_modifier: -1,
                    tag: String::new(),
                    column_name: ShowColumnName::Canonical,
                }),
                transactions,
                commit_in_failed_tag: s.commit_in_failed_tag.clone().unwrap_or_default(),
                reserved_words: s.reserved_words.clone(),
                begin_in_block_notice: s.begin_in_block.clone(),
                no_transaction_notice: s.no_transaction.clone(),
            },
            exchanges,
            functions: Vec::new(),
            server_files,
        }
    }

    /// One-line YAML settings for every `SHOW ALL` parameter of `user` not already in
    /// `skip`, with the context fields from the `pg_settings` dump (`name|context|…`).
    pub fn settings_yaml(
        &self,
        user: &str,
        contexts: &str,
        defaults_scenario: &str,
        skip: &[String],
        checks: Option<&BTreeMap<String, String>>,
    ) -> Vec<String> {
        let ctx: BTreeMap<&str, &str> = contexts
            .lines()
            .filter_map(|l| {
                let mut f = l.split('|');
                Some((f.next()?, f.next()?))
            })
            .collect();
        let reported: Vec<(String, String)> = self
            .status
            .get(defaults_scenario)
            .cloned()
            .unwrap_or_default();
        let q = |s: &str| serde_json::to_string(s).unwrap_or_default();
        // Settings another role's `SHOW ALL` leaves out: only superusers may examine them.
        let others: Vec<&Vec<(String, String)>> = self
            .show_all
            .iter()
            .filter(|(u, _)| u.as_str() != user)
            .map(|(_, rows)| rows)
            .collect();
        let hidden = |name: &str| {
            !others.is_empty()
                && others
                    .iter()
                    .all(|rows| !rows.iter().any(|(n, _)| n == name))
        };
        let mut out = Vec::new();
        for (name, value) in self.show_all.get(user).into_iter().flatten() {
            if skip.iter().any(|s| s.eq_ignore_ascii_case(name)) {
                continue;
            }
            let rep = reported.iter().find(|(n, _)| n == name);
            let value = rep.map(|(_, v)| v.clone()).unwrap_or_else(|| value.clone());
            let mut line = format!(
                "  - {{ name: {}, value: {}",
                q(name),
                q(&value.replace('{', "{{").replace('}', "}}"))
            );
            if rep.is_some() {
                line.push_str(", report: true");
            }
            if hidden(name) {
                line.push_str(", show_error: setting_show_permission");
            }
            match ctx.get(name.as_str()).copied() {
                Some("internal") => line.push_str(", read_only: true"),
                Some("postmaster") => line.push_str(", set_error: setting_restart"),
                Some("sighup") => line.push_str(", set_error: setting_sighup"),
                Some("backend") => {
                    line.push_str(", set_error: setting_after_start, startup_allowed: true");
                }
                Some("superuser-backend") => line.push_str(
                    ", set_error: setting_after_start, startup_allowed: true, \
                     non_superuser_error: setting_permission_backend",
                ),
                Some("superuser") => line.push_str(", non_superuser_error: setting_permission"),
                Some("user") => {}
                other => line.push_str(&format!(" }} # context {other:?}")),
            }
            if !line.ends_with('}') && !line.contains('#') {
                line.push_str(" }");
            }
            // A value is checked only where a session or a startup packet can change it.
            if matches!(
                ctx.get(name.as_str()).copied(),
                Some("user" | "superuser" | "backend" | "superuser-backend")
            ) && let Some(check) = checks.and_then(|c| c.get(name.as_str()))
                && let Some(open) = line.strip_suffix(" }")
            {
                line = format!("{open}, check: {check} }}");
            }
            out.push(line);
        }
        out
    }
}

/// The `check` of each setting, as a YAML flow mapping: its type, unit, range and
/// enumeration from a `pg_settings` dump (`name|vartype|unit|min|max|enumvals|context|boot`),
/// overlaid with the names captured by probing (`values`: setting → fields).
pub fn value_checks(
    types: &str,
    values: &BTreeMap<String, serde_json::Value>,
) -> Result<BTreeMap<String, String>, Box<dyn std::error::Error>> {
    let mut out = BTreeMap::new();
    for line in types.lines() {
        let f: Vec<&str> = line.split('|').collect();
        let [name, vartype, unit, min, max, enumvals, ..] = f.as_slice() else {
            return Err(format!("unreadable pg_settings line: {line}").into());
        };
        let mut check = serde_json::Map::new();
        check.insert("kind".into(), (*vartype).into());
        for (field, v) in [("unit", unit), ("min", min), ("max", max)] {
            if !v.is_empty() {
                check.insert(field.into(), (*v).into());
            }
        }
        if !enumvals.is_empty() {
            let list: Vec<serde_json::Value> = enumvals.split(',').map(Into::into).collect();
            check.insert("values".into(), list.into());
        }
        if let Some(serde_json::Value::Object(more)) = values.get(*name) {
            check.extend(more.clone());
        }
        let text = serde_json::to_string(&check)?;
        // Fails here, not when the persona is loaded, if a captured entry is wrong.
        serde_json::from_str::<rsh_proto_postgres::ValueCheck>(&text)?;
        out.insert((*name).to_owned(), text);
    }
    Ok(out)
}

/// Split raw backend bytes into whole messages (an incomplete tail is dropped).
fn split_raw(mut raw: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while let (Some(&tag), Some(len)) = (raw.first(), raw.get(1..5)) {
        let len = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
        let Some(body) = len.checked_add(1).and_then(|end| raw.get(5..end)) else {
            break;
        };
        out.push((tag, body.to_vec()));
        raw = raw.get(len + 1..).unwrap_or_default();
    }
    out
}

/// Puts each scenario mask's `observed` value back in place of `[masked]`, so that derived
/// exchanges replay a value the reference really sent.
pub fn unmask(sc: &Scenario, t: &Transcript) -> Transcript {
    let mut out = t.clone();
    for (i, mask) in sc.masks.iter().enumerate() {
        let Some(v) = &mask.observed else {
            continue;
        };
        let marker = crate::scenario::marker(i);
        for r in &mut out.replies {
            for m in r.messages.iter_mut().filter(|m| m.tag == mask.tag) {
                m.body = m.body.replace(&marker, v);
            }
        }
    }
    out
}

/// Statements answered like one captured statement. Which statements form a family is a
/// judgement of the descriptor's author (HEURISTIC); the answer is the captured one.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Family {
    pub id: String,
    /// Regular expression over the normalised statement.
    pub pattern: String,
    /// The captured statement whose answer the family gets.
    pub like: String,
    /// The role that asked it. The family answers the roles of its kind: superusers, or the
    /// others.
    pub user: String,
    /// The answer names the role itself (`DROP USER postgres` by `postgres`): only `user`.
    #[serde(default)]
    pub self_only: bool,
    /// Texts of that answer that repeat the statement: literal → `{match.N}`.
    #[serde(default)]
    pub names: BTreeMap<String, String>,
}

impl Derived {
    /// The exchange of one family.
    pub fn family(&self, f: &Family) -> Result<Exchange, String> {
        let like = f.like.trim_end_matches(';');
        let seen = self
            .obs
            .iter()
            .find(|o| {
                o.query == like
                    && o.user == f.user
                    && !o.in_block
                    && o.connection.is_none()
                    && o.params.is_none()
            })
            .ok_or_else(|| format!("{}: no answer to `{like}` for {}", f.id, f.user))?;
        let mut result = seen.result.clone();
        result.effects.clear();
        let named = |t: &Template| {
            let mut s = t.as_str().to_owned();
            for (literal, by) in &f.names {
                s = s.replace(literal.as_str(), by);
            }
            Template::new(s)
        };
        if let Some(ErrorRef::Inline(e)) = &mut result.error {
            for (_, v) in &mut e.fields {
                *v = named(v);
            }
        }
        for n in &mut result.notices {
            for (_, v) in &mut n.fields {
                *v = named(v);
            }
        }
        for cell in result.rows.iter_mut().flatten() {
            if let Some(ValueSpec::Text(t)) = cell
                && f.names.keys().any(|k| t.contains(k.as_str()))
            {
                let template = named(&Template::new(t.replace('{', "{{").replace('}', "}}")));
                *cell = Some(ValueSpec::Form(ValueForm::Template(template)));
            }
        }
        let when = if f.self_only {
            When {
                user: Some(vec![f.user.clone()]),
                ..When::default()
            }
        } else {
            When {
                settings: role_condition(self.superusers.contains(&f.user)),
                ..When::default()
            }
        };
        Ok(Exchange {
            id: format!("family-{}", f.id),
            rule: MatchRule::Pattern(f.pattern.clone()),
            when,
            param_types: None,
            results: vec![result],
        })
    }
}
