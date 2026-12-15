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

use rsh_base::{BoxFuture, ConnInfo, Env};
use serde::{Deserialize, Serialize};

use crate::codec::request::RpcCall;
use crate::events::ResponseSource;
use crate::spec::{LoginAckData, RenderCtx, RenderError, TokenSpec, check, render};
use crate::sql::lexer::{lex, normalize};
use crate::template::Vars;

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
}

impl RequestContext<'_> {
    /// Renders declared tokens with this session's values.
    pub fn render(&self, specs: &[TokenSpec]) -> Result<Vec<u8>, RenderError> {
        render(
            specs,
            &RenderCtx {
                vars: self.vars,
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
            TextMatch::Normalized(s) => Compiled::Normalized(normalize(&lex(s, max_tokens).tokens)),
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
}

/// Replays recorded exchanges.
pub struct RecordedResponder {
    entries: Vec<Entry>,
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
            let (procedure, text) = match &ex.matcher {
                ExchangeMatch::Batch(m) => (None, Some(Compiled::new(m, 100_000)?)),
                ExchangeMatch::Rpc(r) => (
                    Some(r.procedure.to_lowercase()),
                    r.statement
                        .as_ref()
                        .map(|m| Compiled::new(m, 100_000))
                        .transpose()?,
                ),
            };
            entries.push(Entry {
                exchange: ex,
                procedure,
                text,
            });
        }
        Ok(Self { entries })
    }

    /// Loads a YAML descriptor.
    pub fn from_yaml(text: &str) -> Result<Self, DescriptorError> {
        let d: ExchangeDescriptor =
            crate::yaml::from_str(text).map_err(|e| DescriptorError(e.to_string()))?;
        Self::new(d)
    }

    /// Finds the exchange for a request.
    pub fn find(&self, request: &Request<'_>) -> Option<&Exchange> {
        let mut best: Option<(u8, &Entry)> = None;
        for e in &self.entries {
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
                    match &e.text {
                        None => 3,
                        Some(c) => match (statement, normalized) {
                            (Some(s), Some(n)) if c.matches(s, n) => c.rank(),
                            _ => continue,
                        },
                    }
                }
                _ => continue,
            };
            if best.is_none_or(|(r, _)| rank < r) {
                best = Some((rank, e));
            }
        }
        best.map(|(_, e)| &e.exchange)
    }
}

impl BatchResponder for RecordedResponder {
    fn respond<'a>(&'a self, ctx: &'a RequestContext<'a>) -> BoxFuture<'a, Answer> {
        Box::pin(async move {
            let Some(ex) = self.find(&ctx.request) else {
                return Answer::Miss;
            };
            match ctx.render(&ex.response) {
                Ok(tokens) => Answer::Respond {
                    tokens,
                    source: ex.source,
                    rule: Some(ex.name.clone()),
                },
                Err(e) => {
                    tracing::warn!(exchange = %ex.name, error = %e, "recorded exchange failed to render");
                    Answer::Miss
                }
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
