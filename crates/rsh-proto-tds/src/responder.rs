//! Query answering without a database.
//!
//! The engine hands each batch and procedure call it does not handle itself (`USE`, `SET`,
//! transaction control) to a [`BatchResponder`]. [`RecordedResponder`] matches requests
//! against a descriptor of recorded exchanges and replays their token streams; anything it
//! does not know is a [`Answer::Miss`], which the engine answers with the persona's miss
//! behaviour and reports. Another component can implement the trait to try recorded data
//! first and then relay qualified sessions to a real twin.
//!
//! # Descriptor format
//!
//! ```yaml
//! note: "where the exchanges come from"
//! exchanges:
//!   - name: version
//!     match: { batch: { normalized: "select @@version" } }   # or exact / pattern
//!     response:                                              # list of TokenSpec
//!       - col_metadata: { columns: [ { name: "", flags: 1, sql_type: { nvarchar: { len: 512, collation: "0904d00034" } } } ] }
//!       - row: [ "Product 1.0 on {machine}" ]
//!       - done: { status: 16, curcmd: 193, rowcount: 1 }
//!   - name: prepared
//!     match: { rpc: { procedure: sp_executesql, statement: { pattern: "^SELECT NAME FROM SYS\\.DATABASES" } } }
//!     response:
//!       - raw: { hex: "81…", substitutions: [ { offset: 12, encoding: u32_le, value: "{spid}" } ] }
//! ```
//!
//! Matching order: every `exact` rule (raw text equality), then every `normalized` rule
//! (text normalised like the request: comments dropped, whitespace collapsed, names upper
//! case), then every `pattern` rule (a regular expression over the normalised text), each in
//! descriptor order. For procedure calls the statement is the `@stmt` parameter, or the
//! statement position of the well-known prepare/execute procedures.
//!
//! The first capture group of the `pattern` that matched is `{match1}` (and, lower-cased,
//! `{match1_lower}`) in the templates of the response, so that one rule can answer what names
//! the object the client asked for, the way the recorded server does.
//!
//! A call of a procedure that no exchange answers is read by the descriptor's `procedures`
//! block (see [`crate::procedures`]), which says what the recorded server says of the names
//! it does not have.

use std::borrow::Cow;

use rsh_base::{BoxFuture, ConnInfo, Env};
use serde::{Deserialize, Serialize};

use crate::codec::request::{ProcRef, RpcCall};
use crate::events::ResponseSource;
use crate::procedures::{Compiled as CompiledProcedures, Procedures, Stripped, Verdict};
use crate::reframe;
use crate::spec::{LoginAckData, RenderCtx, RenderError, TokenSpec, check, render};
use crate::sql::lexer::{aliases, lex, normalize_lexed};
use crate::template::{Template, Vars};

/// Session state a responder may use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionView {
    /// Session identifier.
    pub spid: u16,
    /// Login name presented.
    pub user: String,
    /// Principal accepted.
    pub principal: String,
    /// Current database.
    pub database: String,
    /// Current language.
    pub language: String,
    /// Negotiated packet size.
    pub packet_size: u32,
    /// Negotiated protocol version.
    pub tds_version: u32,
    /// Options set by `SET` statements, in order.
    pub options: Vec<(String, String)>,
    /// Current transaction descriptor.
    pub transaction: Option<u64>,
}

/// The request handed to a responder.
#[derive(Clone, Copy, Debug)]
pub enum Request<'a> {
    /// A SQL batch.
    Batch {
        /// Text.
        text: &'a str,
        /// Normalised text.
        normalized: &'a str,
    },
    /// One procedure call.
    Rpc {
        /// The call.
        call: &'a RpcCall,
        /// Its statement parameter, if any.
        statement: Option<&'a str>,
        /// Normalised statement.
        normalized: Option<&'a str>,
    },
}

/// Everything a responder sees.
pub struct RequestContext<'a> {
    /// Connection.
    pub conn: &'a ConnInfo,
    /// Session state.
    pub session: &'a SessionView,
    /// The request.
    pub request: Request<'a>,
    pub(crate) vars: &'a Vars,
    pub(crate) env: &'a dyn Env,
    pub(crate) login_ack: Option<&'a LoginAckData>,
    /// The request is a procedure whose statement the engine runs like a batch: an exchange
    /// for that batch answers it when none is for the call.
    pub(crate) statement_runs_as_batch: bool,
}

impl RequestContext<'_> {
    /// Renders declared tokens with this session's values.
    pub fn render(&self, specs: &[TokenSpec]) -> Result<Vec<u8>, RenderError> {
        self.render_with(specs, self.vars)
    }

    fn render_with(&self, specs: &[TokenSpec], vars: &Vars) -> Result<Vec<u8>, RenderError> {
        render(
            specs,
            &RenderCtx {
                vars,
                env: self.env,
                tds_version: self.session.tds_version,
                login_ack: self.login_ack,
                feature_acks: &[],
                fed_auth_info: None,
                transaction: self.session.transaction,
            },
        )
    }
}

/// A responder's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Send this token stream.
    Respond {
        /// Token stream.
        tokens: Vec<u8>,
        /// Where it came from.
        source: ResponseSource,
        /// Rule or exchange name.
        rule: Option<String>,
    },
    /// Not known.
    Miss,
}

/// Answers requests the engine does not handle itself.
pub trait BatchResponder: Send + Sync + 'static {
    /// Answers one batch or one procedure call.
    fn respond<'a>(&'a self, ctx: &'a RequestContext<'a>) -> BoxFuture<'a, Answer>;
}

/// A responder that knows nothing: every request is a miss.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoResponder;

impl BatchResponder for NoResponder {
    fn respond<'a>(&'a self, _ctx: &'a RequestContext<'a>) -> BoxFuture<'a, Answer> {
        Box::pin(async { Answer::Miss })
    }
}

/// How a request text is matched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TextMatch {
    /// Raw text equality.
    Exact(String),
    /// Equality after normalisation (the descriptor text is normalised too).
    Normalized(String),
    /// Regular expression over the normalised text.
    Pattern(String),
}

/// Procedure-call match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcMatch {
    /// Procedure name (case ignored; well-known identifiers map to their names).
    pub procedure: String,
    /// Statement match. Absent: any call of the procedure.
    #[serde(default)]
    pub statement: Option<TextMatch>,
    /// The parameters of the call, all of them and in order. Absent: any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Vec<ParamMatch>>,
}

/// One parameter of a recorded call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamMatch {
    /// Its name (case ignored), empty when it has none.
    #[serde(default)]
    pub name: String,
    /// Its value as [`RpcParam::rendered`](crate::codec::request::RpcParam::rendered) reads
    /// it; `~` for NULL.
    pub value: Option<String>,
}

/// What an exchange answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ExchangeMatch {
    /// A SQL batch.
    Batch(TextMatch),
    /// A procedure call.
    Rpc(RpcMatch),
}

fn default_source() -> ResponseSource {
    ResponseSource::Exact
}

/// One recorded exchange.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exchange {
    /// Name, reported in events.
    pub name: String,
    /// What it answers.
    #[serde(rename = "match")]
    pub matcher: ExchangeMatch,
    /// Only while this is the session's database (case ignored). Such an exchange goes before
    /// one of the same kind of match that names none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    /// Only for clients of this protocol version or a later one: for answers recorded as
    /// bytes, which are framed for the version they were read at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_tds_version: Option<u32>,
    /// Response tokens.
    pub response: Vec<TokenSpec>,
    /// Source tag (default `exact`).
    #[serde(default = "default_source")]
    pub source: ResponseSource,
}

/// A recorded-exchange descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeDescriptor {
    /// Provenance note.
    pub note: String,
    /// Exchanges.
    pub exchanges: Vec<Exchange>,
    /// What the server says of calls of procedures that no exchange answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub procedures: Option<Procedures>,
}

/// A descriptor that fails to load.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid exchange descriptor: {0}")]
pub struct DescriptorError(pub String);

enum Compiled {
    Exact(String),
    Normalized(String),
    Pattern(regex::Regex),
}

impl Compiled {
    fn new(m: &TextMatch, max_tokens: usize) -> Result<Self, DescriptorError> {
        Ok(match m {
            TextMatch::Exact(s) => Compiled::Exact(s.clone()),
            TextMatch::Normalized(s) => Compiled::Normalized(normalize_lexed(&lex(s, max_tokens))),
            TextMatch::Pattern(p) => Compiled::Pattern(
                regex::RegexBuilder::new(p)
                    .size_limit(1 << 20)
                    .build()
                    .map_err(|e| DescriptorError(format!("pattern `{p}`: {e}")))?,
            ),
        })
    }

    fn rank(&self) -> u8 {
        match self {
            Compiled::Exact(_) => 0,
            Compiled::Normalized(_) => 1,
            Compiled::Pattern(_) => 2,
        }
    }

    fn matches(&self, raw: &str, normalized: &str) -> bool {
        match self {
            Compiled::Exact(s) => s == raw,
            Compiled::Normalized(s) => s == normalized,
            Compiled::Pattern(r) => r.is_match(normalized),
        }
    }
}

struct Entry {
    exchange: Exchange,
    procedure: Option<String>,
    text: Option<Compiled>,
    params: Option<Vec<ParamMatch>>,
    /// The names a `normalized` text gives with `AS`, as recorded.
    aliases: Vec<String>,
}

/// The response with the columns that `AS` names called as this request wrote them: a name is
/// not case sensitive in a statement, the column shows the client's spelling.
fn as_written<'a>(entry: &'a Entry, request: &Request<'_>) -> Cow<'a, [TokenSpec]> {
    let recorded = Cow::Borrowed(entry.exchange.response.as_slice());
    let text = match request {
        Request::Batch { text, .. } => Some(*text),
        Request::Rpc { statement, .. } => *statement,
    };
    let Some(text) = text.filter(|_| !entry.aliases.is_empty()) else {
        return recorded;
    };
    let lexed = lex(text, 100_000);
    let asked = aliases(&lexed.tokens);
    if asked.len() != entry.aliases.len() || asked == entry.aliases {
        return recorded;
    }
    let mut response = recorded.into_owned();
    for spec in &mut response {
        let TokenSpec::ColMetadata(metadata) = spec else {
            continue;
        };
        for column in &mut metadata.columns {
            let named = entry
                .aliases
                .iter()
                .position(|a| column.name.is_static() && a == column.name.source());
            if let Some(name) = named.and_then(|i| asked.get(i))
                && name.eq_ignore_ascii_case(column.name.source())
            {
                column.name = Template::literal(name);
            }
        }
    }
    Cow::Owned(response)
}

fn same_parameters(call: &RpcCall, wanted: &[ParamMatch]) -> bool {
    call.params.len() == wanted.len()
        && call.params.iter().zip(wanted).all(|(p, w)| {
            p.name.eq_ignore_ascii_case(&w.name) && p.rendered().as_deref() == w.value.as_deref()
        })
}

/// Replays recorded exchanges.
pub struct RecordedResponder {
    entries: Vec<Entry>,
    procedures: Option<CompiledProcedures>,
}

impl std::fmt::Debug for RecordedResponder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordedResponder")
            .field("exchanges", &self.entries.len())
            .finish()
    }
}

impl RecordedResponder {
    /// Compiles a descriptor.
    pub fn new(desc: ExchangeDescriptor) -> Result<Self, DescriptorError> {
        let mut entries = Vec::new();
        for ex in desc.exchanges {
            check(&ex.response).map_err(|e| DescriptorError(format!("{}: {e}", ex.name)))?;
            let (procedure, text, params) = match &ex.matcher {
                ExchangeMatch::Batch(m) => (None, Some(Compiled::new(m, 100_000)?), None),
                ExchangeMatch::Rpc(r) => (
                    Some(r.procedure.to_lowercase()),
                    r.statement
                        .as_ref()
                        .map(|m| Compiled::new(m, 100_000))
                        .transpose()?,
                    r.params.clone(),
                ),
            };
            let given = match &ex.matcher {
                ExchangeMatch::Batch(TextMatch::Normalized(t)) => Some(t),
                ExchangeMatch::Rpc(RpcMatch {
                    statement: Some(TextMatch::Normalized(t)),
                    ..
                }) => Some(t),
                _ => None,
            };
            let aliases = given.map_or_else(Vec::new, |t| {
                let tokens = lex(t, 100_000).tokens;
                aliases(&tokens).iter().map(|a| (*a).to_owned()).collect()
            });
            entries.push(Entry {
                exchange: ex,
                procedure,
                text,
                params,
                aliases,
            });
        }
        let procedures = desc
            .procedures
            .map(CompiledProcedures::new)
            .transpose()
            .map_err(DescriptorError)?;
        Ok(Self {
            entries,
            procedures,
        })
    }

    /// Loads a YAML descriptor.
    pub fn from_yaml(text: &str) -> Result<Self, DescriptorError> {
        let d: ExchangeDescriptor =
            crate::yaml::from_str(text).map_err(|e| DescriptorError(e.to_string()))?;
        Self::new(d)
    }

    /// Finds the exchange for a request.
    ///
    /// Exchanges bound to a database are taken into account whatever the database; while
    /// answering, only those of the session's database are.
    pub fn find(&self, request: &Request<'_>) -> Option<&Exchange> {
        self.best(request, None, u32::MAX).map(|e| &e.exchange)
    }

    /// The first capture group of the matching pattern, if it has one that took part.
    fn capture(entry: &Entry, request: &Request<'_>) -> Option<String> {
        let Some(Compiled::Pattern(pattern)) = &entry.text else {
            return None;
        };
        let normalized = match request {
            Request::Batch { normalized, .. } => normalized,
            Request::Rpc { normalized, .. } => (*normalized)?,
        };
        let group = pattern.captures(normalized)?.get(1)?;
        Some(group.as_str().to_owned())
    }

    fn best(
        &self,
        request: &Request<'_>,
        database: Option<&str>,
        tds_version: u32,
    ) -> Option<&Entry> {
        let mut best: Option<((u8, bool), &Entry)> = None;
        for e in &self.entries {
            if e.exchange.min_tds_version.is_some_and(|v| tds_version < v) {
                continue;
            }
            if let (Some(wanted), Some(current)) = (&e.exchange.database, database)
                && !wanted.eq_ignore_ascii_case(current)
            {
                continue;
            }
            let rank = match (request, &e.procedure) {
                (Request::Batch { text, normalized }, None) => match &e.text {
                    Some(c) if c.matches(text, normalized) => c.rank(),
                    _ => continue,
                },
                (
                    Request::Rpc {
                        call,
                        statement,
                        normalized,
                    },
                    Some(p),
                ) => {
                    if call.proc.display_name().to_lowercase() != *p {
                        continue;
                    }
                    if e.params
                        .as_ref()
                        .is_some_and(|wanted| !same_parameters(call, wanted))
                    {
                        continue;
                    }
                    match &e.text {
                        None if e.params.is_some() => 2,
                        None => 3,
                        Some(c) => match (statement, normalized) {
                            (Some(s), Some(n)) if c.matches(s, n) => c.rank(),
                            _ => continue,
                        },
                    }
                }
                _ => continue,
            };
            let rank = (rank, e.exchange.database.is_none());
            if best.is_none_or(|(r, _)| rank < r) {
                best = Some((rank, e));
            }
        }
        best.map(|(_, e)| e)
    }
}

impl RecordedResponder {
    /// The answer of an exchange.
    fn replay(&self, ctx: &RequestContext<'_>, entry: &Entry, request: &Request<'_>) -> Answer {
        let ex = &entry.exchange;
        let response = as_written(entry, request);
        let rendered = match Self::capture(entry, request) {
            Some(group) => {
                let mut vars = ctx.vars.clone();
                vars.match1 = group;
                ctx.render_with(&response, &vars)
            }
            None => ctx.render(&response),
        };
        match rendered {
            Ok(tokens) => Answer::Respond {
                // Rows recorded from a newer client, in the form this one can read.
                tokens: reframe::without_null_bitmaps(tokens, ctx.session.tds_version),
                source: ex.source,
                rule: Some(ex.name.clone()),
            },
            Err(e) => {
                tracing::warn!(exchange = %ex.name, error = %e, "recorded exchange failed to render");
                Answer::Miss
            }
        }
    }

    /// The answer to a procedure call that no exchange is for.
    fn call_of_unrecorded(&self, ctx: &RequestContext<'_>, request: Request<'_>) -> Answer {
        let Some(procedures) = &self.procedures else {
            return Answer::Miss;
        };
        let current = ctx.session.database.as_str();
        let verdict = match request {
            Request::Batch { text, .. } => procedures.batch(text, current),
            // A procedure that runs a statement is the engine's, with or without one.
            Request::Rpc {
                statement: Some(_), ..
            } => return Answer::Miss,
            Request::Rpc { call, .. } => procedures.call(call, &call.proc.display_name(), current),
        };
        match verdict {
            Verdict::Known { call: Some(call) } => self.without_qualifiers(ctx, request, &call),
            Verdict::Known { call: None } => self.bare_name(ctx, request),
            Verdict::Unclaimed => Answer::Miss,
            Verdict::Say {
                rule,
                response,
                signature,
                word,
            } => {
                let mut vars = ctx.vars.clone();
                vars.signature = signature;
                vars.match1 = word;
                match ctx.render_with(response, &vars) {
                    Ok(tokens) => Answer::Respond {
                        tokens: match request {
                            Request::Batch { .. } => tokens,
                            Request::Rpc { .. } => {
                                reframe::as_call(&tokens, ctx.session.tds_version)
                            }
                        },
                        source: ResponseSource::Miss,
                        rule: Some(rule.into()),
                    },
                    Err(e) => {
                        tracing::warn!(rule, error = %e, "a procedure answer failed to render");
                        Answer::Miss
                    }
                }
            }
        }
    }

    /// A batch that starts with the name of a procedure the server has, without `EXEC`, runs
    /// it: the answer recorded with `EXEC` is its answer.
    fn bare_name(&self, ctx: &RequestContext<'_>, asked: Request<'_>) -> Answer {
        let Request::Batch { text, normalized } = asked else {
            return Answer::Miss;
        };
        // `normalized` starts with the first word, upper case.
        if matches!(normalized.split(' ').next(), Some("EXEC" | "EXECUTE")) {
            return Answer::Miss;
        }
        let batch = format!("EXEC {text}");
        let normalized = format!("EXEC {normalized}");
        let request = Request::Batch {
            text: &batch,
            normalized: &normalized,
        };
        let database = Some(ctx.session.database.as_str());
        match self.best(&request, database, ctx.session.tds_version) {
            Some(entry) => self.replay(ctx, entry, &request),
            None => Answer::Miss,
        }
    }

    /// The recorded answer of a system procedure asked with qualifiers it does not need: that
    /// of the name alone in the database named.
    fn without_qualifiers(
        &self,
        ctx: &RequestContext<'_>,
        asked: Request<'_>,
        call: &Stripped,
    ) -> Answer {
        let version = ctx.session.tds_version;
        let database = Some(call.database.as_str());
        match asked {
            Request::Batch { .. } => {
                let normalized = normalize_lexed(&lex(&call.batch, 100_000));
                let request = Request::Batch {
                    text: &call.batch,
                    normalized: &normalized,
                };
                match self.best(&request, database, version) {
                    Some(entry) => self.replay(ctx, entry, &request),
                    None => Answer::Miss,
                }
            }
            Request::Rpc { call: rpc, .. } => {
                let bare = RpcCall {
                    proc: ProcRef::Name {
                        name: call.name.clone(),
                    },
                    ..rpc.clone()
                };
                let request = Request::Rpc {
                    call: &bare,
                    statement: None,
                    normalized: None,
                };
                match self.best(&request, database, version) {
                    Some(entry) => self.replay(ctx, entry, &request),
                    None => Answer::Miss,
                }
            }
        }
    }
}

impl BatchResponder for RecordedResponder {
    fn respond<'a>(&'a self, ctx: &'a RequestContext<'a>) -> BoxFuture<'a, Answer> {
        Box::pin(async move {
            let database = Some(ctx.session.database.as_str());
            let version = ctx.session.tds_version;
            let as_batch = match ctx.request {
                Request::Rpc {
                    statement: Some(text),
                    normalized: Some(normalized),
                    ..
                } if ctx.statement_runs_as_batch => Some(Request::Batch { text, normalized }),
                _ => None,
            };
            let found = self
                .best(&ctx.request, database, version)
                .map(|e| (e, ctx.request))
                .or_else(|| {
                    let batch = as_batch?;
                    self.best(&batch, database, version).map(|e| (e, batch))
                });
            match found {
                Some((entry, request)) => self.replay(ctx, entry, &request),
                // The statement a procedure runs is read like a batch.
                None => self.call_of_unrecorded(ctx, as_batch.unwrap_or(ctx.request)),
            }
        })
    }
}

/// The statement parameter of a call, by name (`@stmt`, `@statement`) or by the position the
/// well-known prepare/execute procedures use.
pub fn statement_of(call: &RpcCall) -> Option<String> {
    use crate::codec::types::code;
    let is_text = |p: &crate::codec::request::RpcParam| {
        matches!(
            p.type_info.code(),
            code::NVARCHAR
                | code::NCHAR
                | code::NTEXT
                | code::BIGVARCHAR
                | code::BIGCHAR
                | code::TEXT
        )
    };
    if let Some(p) = call
        .params
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case("@stmt") || p.name.eq_ignore_ascii_case("@statement"))
    {
        return p.rendered();
    }
    let index = match call.proc.display_name().to_lowercase().as_str() {
        "sp_executesql" => 0,
        "sp_cursoropen" => 1,
        "sp_prepare" | "sp_prepexec" | "sp_cursorprepare" | "sp_cursorprepexec" => 2,
        _ => return None,
    };
    call.params
        .get(index)
        .filter(|p| is_text(p))
        .and_then(|p| p.rendered())
}
